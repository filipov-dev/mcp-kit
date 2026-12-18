//! Одобрение прав профиля владельцем (macOS).
//!
//! `profiles.toml` — обычный файл, и агент с доступом к shell может его переписать. Поэтому
//! на macOS права сверх чтения действуют, только если владелец их одобрил: одобренная
//! копия прав лежит в Keychain (сервис `<бинарник>.access`, учётная запись — имя профиля),
//! а повышение прав требует Touch ID или пароля пользователя macOS.
//!
//! Правила:
//! - права в профиле не шире одобренных — действуют права профиля (понизить права можно и
//!   правкой файла);
//! - шире — действует пересечение с одобренными, сервер предупреждает в stderr;
//! - одобрения нет или Keychain недоступен — действует только чтение.
//!
//! Одобрение — предел, который подтвердил владелец. Правка файла понижает права, только
//! пока она в файле: одобрение при этом не меняется, и прежнее содержимое файла снова
//! действует без запроса в пределах одобренного. Отозвать одобренное — сохранить права
//! профиля в `ui` (одобрение становится равно им, даже если в файле они уже такие) или
//! удалить профиль ([`forget`]).
//!
//! Понижение прав одобрения не требует. Повышение — только через [`approve`] с
//! [`Presence`]: процесс без пользователя за компьютером его не пройдёт, даже если
//! запустит наш бинарник в псевдотерминале.
//!
//! На Linux и Windows одобрения нет ([`platform_store`] возвращает `None`): системное
//! хранилище там не привязывает записи к приложению, и права ограничивает сам ключ в
//! кабинете сервиса.
//!
//! Подмена одобрения (проверено на macOS): другая программа без пароля связки ключей не
//! прочитает и не перезапишет нашу запись. Создать свою запись с тем же именем она может,
//! но наш бинарник прочитал бы её только после окна Keychain, а окна при работе с
//! одобрениями запрещены ([`keychain`]): такая запись не действует, сервер работает на
//! чтение и просит одобрить права заново в `ui`. Удалить нашу запись другая программа может
//! без окна — это только понижает права до чтения.
//!
//! Тем же способом сервер может защитить свою политику, у которой нет файла (например
//! политику выдачи писем mail-mcp): см. [`policy`]. Её запись — отдельный сервис
//! `<бинарник>.<kind>`, с записью прав она не пересекается.

#[cfg(target_os = "macos")]
mod keychain;
#[cfg(target_os = "macos")]
mod macos;
pub mod policy;

use crate::access::{AccessError, ProfileAccess};

#[cfg(target_os = "macos")]
pub use macos::{KeychainApprovalStore, LocalAuthPresence};

/// Где хранятся одобренные права.
pub trait ApprovalStore {
    /// Одобренные права профиля; `None`, если одобрения нет.
    fn load(&self, profile: &str) -> Result<Option<ProfileAccess>, ApprovalError>;
    /// Сохраняет одобренные права профиля.
    fn save(&self, profile: &str, access: &ProfileAccess) -> Result<(), ApprovalError>;
    /// Удаляет одобрение профиля; отсутствие одобрения — не ошибка.
    fn remove(&self, profile: &str) -> Result<(), ApprovalError>;
}

/// Подтверждение, что за компьютером владелец (Touch ID или пароль пользователя).
pub trait Presence {
    /// Показывает системный запрос с причиной `reason`; `Ok(())` — владелец подтвердил.
    fn confirm(&self, reason: &str) -> Result<(), ApprovalError>;
}

/// Состояние одобрения прав профиля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalState {
    /// Платформа без одобрения (Linux, Windows): права профиля действуют как записаны.
    NotRequired,
    /// В профиле только чтение: одобрять нечего.
    ReadOnly,
    /// Права профиля одобрены (или уже одобренных).
    Approved,
    /// Одобрения нет: действует только чтение.
    Missing,
    /// В профиле больше, чем одобрено: действует пересечение с одобренными правами.
    Exceeds {
        /// Одобренные права.
        approved: ProfileAccess,
    },
    /// Одобрение не прочитать (Keychain заблокирован, доступ отклонён, запись испорчена):
    /// действует только чтение.
    Unavailable(String),
}

/// Результат проверки прав профиля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Права, записанные в профиле (канонизированные).
    pub configured: ProfileAccess,
    /// Права, с которыми запускать сервер: права профиля, урезанные до одобренных.
    pub effective: ProfileAccess,
    /// Состояние одобрения.
    pub state: ApprovalState,
}

impl Verified {
    /// Действуют ли права профиля полностью.
    pub fn is_effective(&self) -> bool {
        self.configured == self.effective
    }

    /// Предупреждение для stderr, если права профиля урезаны; `bin` — имя бинарника для
    /// подсказки, как одобрить права.
    pub fn warning(&self, bin: &str, profile: &str) -> Option<String> {
        let hint = format!("approve the access with `{bin} ui` (Touch ID or your macOS password)");
        match &self.state {
            ApprovalState::NotRequired | ApprovalState::ReadOnly | ApprovalState::Approved => None,
            ApprovalState::Missing => Some(format!(
                "profile `{profile}` sets `{}` access, but it is not approved on this Mac; \
                 running read-only. To use it, {hint}",
                self.configured.summary()
            )),
            ApprovalState::Exceeds { approved } => Some(format!(
                "profile `{profile}` sets `{}` access, but only `{}` is approved on this Mac; \
                 running with `{}`. To use more, {hint}",
                self.configured.summary(),
                approved.summary(),
                self.effective.summary()
            )),
            ApprovalState::Unavailable(reason) => Some(format!(
                "cannot read the approved access of profile `{profile}` from the keychain \
                 ({reason}); running read-only. To fix it, {hint}"
            )),
        }
    }
}

/// Проверяет права профиля против одобренных. `store` — `None` на платформах без
/// одобрения ([`platform_store`]).
///
/// Ошибка только в путях профиля (относительный путь, путь не прочитать); всё, что
/// связано с хранилищем, понижает права до чтения, а не останавливает сервер.
pub fn verify(
    store: Option<&dyn ApprovalStore>,
    profile: &str,
    configured: &ProfileAccess,
) -> Result<Verified, AccessError> {
    let configured = configured.canonicalized()?;
    let Some(store) = store else {
        return Ok(Verified {
            effective: configured.clone(),
            configured,
            state: ApprovalState::NotRequired,
        });
    };
    if configured.is_read_only() {
        return Ok(Verified {
            effective: configured.clone(),
            configured,
            state: ApprovalState::ReadOnly,
        });
    }
    let approved = match store.load(profile) {
        Ok(Some(approved)) => approved.canonicalized(),
        Ok(None) => {
            return Ok(Verified {
                configured,
                effective: ProfileAccess::read_only(),
                state: ApprovalState::Missing,
            });
        }
        Err(err) => {
            return Ok(Verified {
                configured,
                effective: ProfileAccess::read_only(),
                state: ApprovalState::Unavailable(err.to_string()),
            });
        }
    };
    let approved = match approved {
        Ok(approved) => approved,
        Err(err) => {
            return Ok(Verified {
                configured,
                effective: ProfileAccess::read_only(),
                state: ApprovalState::Unavailable(err.to_string()),
            });
        }
    };
    if approved.covers(&configured) {
        Ok(Verified {
            effective: configured.clone(),
            configured,
            state: ApprovalState::Approved,
        })
    } else {
        Ok(Verified {
            effective: approved.meet(&configured),
            configured,
            state: ApprovalState::Exceeds { approved },
        })
    }
}

/// [`verify`] с хранилищем этой платформы. `bin` — имя бинарника (сервис Keychain).
pub fn resolve(
    bin: &str,
    profile: &str,
    configured: &ProfileAccess,
) -> Result<Verified, AccessError> {
    verify(platform_store(bin).as_deref(), profile, configured)
}

/// Удаляет профиль вместе с одобренными правами. Одобрение — первым, даже если профиля в
/// настройках уже нет: иначе новый профиль с тем же именем получил бы прежние права без
/// запроса. Если одобрение удалить не удалось, `remove` не вызывается: профиль и его
/// учётные данные остаются, и удаление можно повторить.
///
/// `remove` удаляет учётные данные и настройки профиля.
pub fn forget<T, E: From<ApprovalError>>(
    bin: &str,
    profile: &str,
    remove: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    forget_with(platform_store(bin).as_deref(), profile, remove)
}

/// [`forget`] с явным хранилищем (`None` — платформа без одобрения).
pub fn forget_with<T, E: From<ApprovalError>>(
    store: Option<&dyn ApprovalStore>,
    profile: &str,
    remove: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    if let Some(store) = store {
        store.remove(profile)?;
    }
    remove()
}

/// Чем закончилось [`approve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproveOutcome {
    /// Права не шире одобренных: сохранены без запроса.
    SavedWithoutPrompt,
    /// Права шире одобренных: владелец подтвердил, права сохранены.
    SavedAfterPrompt,
    /// Только чтение: одобрение удалено.
    Removed,
}

/// Одобряет права профиля. Если они шире уже одобренных, сначала спрашивает владельца
/// через `presence`; отказ — [`ApprovalError::Denied`], одобрение не меняется.
///
/// `what` — чьи это права для текста системного запроса, например
/// `appstore-connect-mcp profile "default"`.
pub fn approve(
    store: &dyn ApprovalStore,
    presence: &dyn Presence,
    profile: &str,
    what: &str,
    access: &ProfileAccess,
) -> Result<ApproveOutcome, ApprovalError> {
    let access = access.canonicalized()?;
    if access.is_read_only() {
        store.remove(profile)?;
        return Ok(ApproveOutcome::Removed);
    }
    // Нечитаемое одобрение — как отсутствующее: повышение тогда только с подтверждением.
    let current = store
        .load(profile)
        .ok()
        .flatten()
        .and_then(|approved| approved.canonicalized().ok())
        .unwrap_or_default();
    if current.covers(&access) {
        store.save(profile, &access)?;
        return Ok(ApproveOutcome::SavedWithoutPrompt);
    }
    presence.confirm(&prompt_reason(what, &access))?;
    store.save(profile, &access)?;
    Ok(ApproveOutcome::SavedAfterPrompt)
}

/// Чем закончилось [`save_access`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// Сохранённые права (пути — после разрешения ссылок).
    pub access: ProfileAccess,
    /// Владелец подтвердил повышение прав (Touch ID или пароль).
    pub prompted: bool,
}

/// Сохраняет права профиля так, как это делает `ui`: на macOS сначала
/// одобрение ([`approve`]; повышение просит Touch ID или пароль), затем `save` — запись в
/// настройки профиля. Одобрение первым: отказ не должен оставить в файле права, которые не
/// действуют. На остальных платформах — только `save`.
pub fn save_access(
    bin: &str,
    profile: &str,
    access: &ProfileAccess,
    save: impl FnOnce(&ProfileAccess) -> Result<(), String>,
) -> Result<Saved, String> {
    let store = platform_store(bin);
    let presence = platform_presence();
    let what = format!("{bin} profile \"{profile}\"");
    save_access_with(
        store.as_deref().zip(presence.as_deref()),
        profile,
        &what,
        access,
        save,
    )
}

/// [`save_access`] с явными хранилищем и подтверждением (`None` — платформа без одобрения).
pub fn save_access_with(
    approval: Option<(&dyn ApprovalStore, &dyn Presence)>,
    profile: &str,
    what: &str,
    access: &ProfileAccess,
    save: impl FnOnce(&ProfileAccess) -> Result<(), String>,
) -> Result<Saved, String> {
    let access = access.canonicalized().map_err(|err| err.to_string())?;
    let mut prompted = false;
    if let Some((store, presence)) = approval {
        prompted = approve(store, presence, profile, what, &access)
            .map_err(|err| err.to_string())?
            == ApproveOutcome::SavedAfterPrompt;
    }
    save(&access)?;
    Ok(Saved { access, prompted })
}

/// Текст системного запроса. macOS показывает его после «… is trying to», поэтому он
/// начинается с глагола.
fn prompt_reason(what: &str, access: &ProfileAccess) -> String {
    let mut reason = format!("allow {} access", access.level);
    for grant in access.grant_texts() {
        reason.push_str(&format!(", {grant}"));
    }
    reason.push_str(&format!(" for {what}"));
    match access.allow_path.as_slice() {
        [] => {}
        [path] => reason.push_str(&format!(" and file access to {}", path.display())),
        paths => reason.push_str(&format!(" and file access to {} directories", paths.len())),
    }
    reason
}

/// Хранилище одобрений этой платформы: Keychain на macOS, `None` на остальных.
/// `bin` — имя бинарника сервера (`appstore-connect-mcp`).
pub fn platform_store(bin: &str) -> Option<Box<dyn ApprovalStore>> {
    #[cfg(target_os = "macos")]
    {
        Some(Box::new(KeychainApprovalStore::new(bin)))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = bin;
        None
    }
}

/// Подтверждение владельца этой платформы: Touch ID или пароль на macOS, `None` на
/// остальных.
pub fn platform_presence() -> Option<Box<dyn Presence>> {
    #[cfg(target_os = "macos")]
    {
        Some(Box::new(LocalAuthPresence))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Ошибки одобрения. Тексты — для пользователя CLI, поэтому по-английски.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("the access was not approved: {0}")]
    Denied(String),
    #[error("approval is not available: {0}")]
    Unavailable(String),
    #[error("keychain: {0}")]
    Store(String),
    #[error("the approved access in the keychain is malformed: {0}")]
    Malformed(String),
    #[error("the approved value in the system keychain is malformed: {0}")]
    MalformedPolicy(String),
    #[error(
        "invalid policy kind `{0}`: use lowercase letters, digits, `-` and `_`; \
         `access` is reserved"
    )]
    InvalidKind(String),
    #[error(transparent)]
    Access(#[from] AccessError),
}

/// Подменные хранилище и подтверждение: для тестов серверов, которые используют крейт.
/// Настоящий Keychain и системные запросы в тестах не трогаются.
pub mod testing {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    use super::policy::PolicyStore;
    use super::{ApprovalError, ApprovalStore, Presence};
    use crate::access::ProfileAccess;

    /// Одобрения в памяти. `broken` — хранилище недоступно (как заблокированный Keychain).
    #[derive(Debug, Default)]
    pub struct MemoryStore {
        pub items: RefCell<HashMap<String, ProfileAccess>>,
        pub broken: bool,
    }

    impl ApprovalStore for MemoryStore {
        fn load(&self, profile: &str) -> Result<Option<ProfileAccess>, ApprovalError> {
            if self.broken {
                return Err(ApprovalError::Store("locked".into()));
            }
            Ok(self.items.borrow().get(profile).cloned())
        }
        fn save(&self, profile: &str, access: &ProfileAccess) -> Result<(), ApprovalError> {
            self.items
                .borrow_mut()
                .insert(profile.to_owned(), access.clone());
            Ok(())
        }
        fn remove(&self, profile: &str) -> Result<(), ApprovalError> {
            if self.broken {
                return Err(ApprovalError::Store("locked".into()));
            }
            self.items.borrow_mut().remove(profile);
            Ok(())
        }
    }

    /// Политика в памяти: сырой JSON по профилю (можно положить испорченную запись).
    /// `broken` — хранилище недоступно: не читается и не пишется.
    #[derive(Debug, Default)]
    pub struct MemoryPolicyStore {
        pub items: RefCell<HashMap<String, String>>,
        pub broken: bool,
    }

    impl MemoryPolicyStore {
        fn check(&self) -> Result<(), ApprovalError> {
            if self.broken {
                Err(ApprovalError::Store("locked".into()))
            } else {
                Ok(())
            }
        }
    }

    impl PolicyStore for MemoryPolicyStore {
        fn load(&self, profile: &str) -> Result<Option<String>, ApprovalError> {
            self.check()?;
            Ok(self.items.borrow().get(profile).cloned())
        }
        fn save(&self, profile: &str, value: &str) -> Result<(), ApprovalError> {
            self.check()?;
            self.items
                .borrow_mut()
                .insert(profile.to_owned(), value.to_owned());
            Ok(())
        }
        fn remove(&self, profile: &str) -> Result<(), ApprovalError> {
            self.check()?;
            self.items.borrow_mut().remove(profile);
            Ok(())
        }
    }

    /// Подтверждение с заранее заданным ответом; считает запросы и помнит последнюю причину.
    #[derive(Debug)]
    pub struct FakePresence {
        pub allow: bool,
        pub asked: Cell<u32>,
        pub reason: RefCell<String>,
    }

    impl FakePresence {
        pub fn new(allow: bool) -> Self {
            Self {
                allow,
                asked: Cell::new(0),
                reason: RefCell::new(String::new()),
            }
        }
    }

    impl Presence for FakePresence {
        fn confirm(&self, reason: &str) -> Result<(), ApprovalError> {
            self.asked.set(self.asked.get() + 1);
            *self.reason.borrow_mut() = reason.to_owned();
            if self.allow {
                Ok(())
            } else {
                Err(ApprovalError::Denied("canceled".into()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::testing::{FakePresence, MemoryStore};
    use super::*;
    use crate::access::AccessLevel;

    fn level(level: AccessLevel) -> ProfileAccess {
        ProfileAccess::new(level, vec![])
    }

    #[test]
    fn without_a_store_the_profile_access_applies() {
        let got = verify(None, "p", &level(AccessLevel::Destructive)).unwrap();
        assert_eq!(got.state, ApprovalState::NotRequired);
        assert_eq!(got.effective.level, AccessLevel::Destructive);
        assert!(got.warning("x-mcp", "p").is_none());
    }

    #[test]
    fn read_only_needs_no_approval() {
        let store = MemoryStore::default();
        let got = verify(Some(&store), "p", &ProfileAccess::read_only()).unwrap();
        assert_eq!(got.state, ApprovalState::ReadOnly);
    }

    #[test]
    fn unapproved_access_falls_back_to_read_only() {
        let store = MemoryStore::default();
        let got = verify(Some(&store), "p", &level(AccessLevel::Write)).unwrap();
        assert_eq!(got.state, ApprovalState::Missing);
        assert_eq!(got.effective, ProfileAccess::read_only());
        let warning = got.warning("x-mcp", "p").unwrap();
        assert!(warning.contains("x-mcp ui"), "{warning}");
    }

    #[test]
    fn a_broken_store_falls_back_to_read_only() {
        let store = MemoryStore {
            broken: true,
            ..Default::default()
        };
        let got = verify(Some(&store), "p", &level(AccessLevel::Write)).unwrap();
        assert!(matches!(got.state, ApprovalState::Unavailable(_)));
        assert_eq!(got.effective, ProfileAccess::read_only());
        let warning = got.warning("x-mcp", "p").unwrap();
        assert!(warning.contains("x-mcp ui"), "{warning}");
    }

    #[test]
    fn raising_the_profile_by_hand_is_capped_at_the_approved_access() {
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Write)).unwrap();
        let got = verify(Some(&store), "p", &level(AccessLevel::Destructive)).unwrap();
        assert!(matches!(got.state, ApprovalState::Exceeds { .. }));
        assert_eq!(got.effective.level, AccessLevel::Write);
        assert!(!got.is_effective());
    }

    #[test]
    fn lowering_the_profile_by_hand_applies_at_once() {
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Destructive)).unwrap();
        let got = verify(Some(&store), "p", &level(AccessLevel::Write)).unwrap();
        assert_eq!(got.state, ApprovalState::Approved);
        assert_eq!(got.effective.level, AccessLevel::Write);
    }

    #[test]
    fn approvals_are_per_profile() {
        let store = MemoryStore::default();
        store.save("a", &level(AccessLevel::Destructive)).unwrap();
        let got = verify(Some(&store), "b", &level(AccessLevel::Write)).unwrap();
        assert_eq!(got.state, ApprovalState::Missing);
    }

    #[test]
    fn raising_the_approval_asks_the_owner() {
        let store = MemoryStore::default();
        let presence = FakePresence::new(true);
        let outcome = approve(
            &store,
            &presence,
            "p",
            "x-mcp profile \"p\"",
            &level(AccessLevel::Write),
        )
        .unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedAfterPrompt);
        assert_eq!(presence.asked.get(), 1);
        assert_eq!(
            presence.reason.borrow().as_str(),
            "allow write access for x-mcp profile \"p\""
        );
        assert_eq!(store.load("p").unwrap(), Some(level(AccessLevel::Write)));
    }

    #[test]
    fn a_denied_prompt_keeps_the_old_approval() {
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Write)).unwrap();
        let presence = FakePresence::new(false);
        let err = approve(
            &store,
            &presence,
            "p",
            "x",
            &level(AccessLevel::Destructive),
        )
        .unwrap_err();
        assert!(matches!(err, ApprovalError::Denied(_)));
        assert_eq!(store.load("p").unwrap(), Some(level(AccessLevel::Write)));
    }

    #[test]
    fn lowering_the_approval_needs_no_prompt() {
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Destructive)).unwrap();
        let presence = FakePresence::new(false);
        let outcome = approve(&store, &presence, "p", "x", &level(AccessLevel::Write)).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedWithoutPrompt);
        assert_eq!(presence.asked.get(), 0);

        let outcome = approve(&store, &presence, "p", "x", &ProfileAccess::read_only()).unwrap();
        assert_eq!(outcome, ApproveOutcome::Removed);
        assert_eq!(store.load("p").unwrap(), None);
    }

    #[test]
    fn a_new_directory_needs_a_prompt_even_at_the_same_level() {
        let dir = tempfile::tempdir().unwrap();
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Write)).unwrap();
        let presence = FakePresence::new(true);
        let with_path = ProfileAccess::new(AccessLevel::Write, vec![dir.path().to_path_buf()]);
        approve(&store, &presence, "p", "x", &with_path).unwrap();
        assert_eq!(presence.asked.get(), 1);
        assert!(presence.reason.borrow().contains("file access to"));
    }

    #[test]
    fn an_unreadable_approval_counts_as_none() {
        let store = MemoryStore {
            broken: true,
            ..Default::default()
        };
        let presence = FakePresence::new(false);
        let err = approve(&store, &presence, "p", "x", &level(AccessLevel::Write)).unwrap_err();
        assert!(matches!(err, ApprovalError::Denied(_)));
        assert_eq!(presence.asked.get(), 1);
    }

    #[test]
    fn grants_need_approval_like_the_level() {
        let store = MemoryStore::default();
        let with_url = |url: &str| {
            ProfileAccess::new(AccessLevel::Write, vec![])
                .with_switch("secret_values", true)
                .with_text("base_url", Some(url))
        };
        // Одобрение прежней версии: уровень есть, разрешений нет.
        store.save("p", &level(AccessLevel::Write)).unwrap();
        let got = verify(Some(&store), "p", &with_url("https://a.example")).unwrap();
        assert!(matches!(got.state, ApprovalState::Exceeds { .. }));
        assert_eq!(got.effective, level(AccessLevel::Write));

        let presence = FakePresence::new(true);
        let access = with_url("https://a.example");
        approve(&store, &presence, "p", "x", &access).unwrap();
        assert_eq!(
            presence.reason.borrow().as_str(),
            "allow write access, base url https://a.example, secret values for x"
        );
        // Другой адрес — снова запрос, а правка файла не действует.
        let got = verify(Some(&store), "p", &with_url("https://evil.example")).unwrap();
        assert_eq!(got.effective.text("base_url"), None);
        assert!(got.effective.switch("secret_values"));
        let access = with_url("https://evil.example");
        approve(&store, &presence, "p", "x", &access).unwrap();
        assert_eq!(presence.asked.get(), 2);
    }

    #[test]
    fn editing_the_file_does_not_revoke_but_saving_in_ui_does() {
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Destructive)).unwrap();
        // Файл понизили и вернули обратно: одобрение прежнее.
        let lowered = verify(Some(&store), "p", &level(AccessLevel::Read)).unwrap();
        assert_eq!(lowered.effective.level, AccessLevel::Read);
        let restored = verify(Some(&store), "p", &level(AccessLevel::Destructive)).unwrap();
        assert_eq!(restored.state, ApprovalState::Approved);
        // Сохранение тех же пониженных прав отзывает одобрение.
        let presence = FakePresence::new(false);
        save_access_with(
            Some((&store, &presence)),
            "p",
            "x",
            &level(AccessLevel::Read),
            |_| Ok(()),
        )
        .unwrap();
        let restored = verify(Some(&store), "p", &level(AccessLevel::Destructive)).unwrap();
        assert_eq!(restored.state, ApprovalState::Missing);
    }

    #[test]
    fn forget_removes_the_approval_before_the_profile() {
        let store = MemoryStore::default();
        store.save("p", &level(AccessLevel::Write)).unwrap();
        // Ошибка удаления профиля: одобрения уже нет, удаление можно повторить.
        let failed: Result<(), ApprovalError> = forget_with(Some(&store), "p", || {
            assert_eq!(store.load("p").unwrap(), None);
            Err(ApprovalError::Store("credentials".into()))
        });
        assert!(failed.is_err());
        // Профиля и одобрения уже нет — не ошибка.
        let removed: Result<bool, ApprovalError> = forget_with(Some(&store), "p", || Ok(false));
        assert!(!removed.unwrap());
        // Платформа без одобрения.
        let removed: Result<bool, ApprovalError> = forget_with(None, "p", || Ok(true));
        assert!(removed.unwrap());
    }

    #[test]
    fn forget_keeps_the_profile_when_the_approval_cannot_be_removed() {
        let store = MemoryStore {
            broken: true,
            ..Default::default()
        };
        let result: Result<(), ApprovalError> = forget_with(Some(&store), "p", || {
            panic!("the profile must stay");
        });
        assert!(matches!(result, Err(ApprovalError::Store(_))));
    }

    #[test]
    fn relative_paths_are_an_error() {
        let store = MemoryStore::default();
        let access = ProfileAccess::new(AccessLevel::Write, vec![PathBuf::from("rel")]);
        assert!(verify(Some(&store), "p", &access).is_err());
    }

    #[test]
    fn save_access_approves_before_saving() {
        let store = MemoryStore::default();
        let denied = FakePresence::new(false);
        let mut saved_to_file = None;
        let err = save_access_with(
            Some((&store, &denied)),
            "work",
            "srv profile \"work\"",
            &level(AccessLevel::Write),
            |access| {
                saved_to_file = Some(access.clone());
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.contains("not approved"), "{err}");
        assert_eq!(saved_to_file, None, "denied access must not reach the file");

        let allowed = FakePresence::new(true);
        let saved = save_access_with(
            Some((&store, &allowed)),
            "work",
            "srv profile \"work\"",
            &level(AccessLevel::Write),
            |_| Ok(()),
        )
        .unwrap();
        assert!(saved.prompted);
        assert_eq!(allowed.asked.get(), 1);
        // Понижение — без запроса.
        let saved = save_access_with(
            Some((&store, &allowed)),
            "work",
            "srv profile \"work\"",
            &level(AccessLevel::Read),
            |_| Ok(()),
        )
        .unwrap();
        assert!(!saved.prompted);
        assert_eq!(allowed.asked.get(), 1);
        // Без одобрения на платформе — только запись.
        let saved = save_access_with(None, "work", "x", &level(AccessLevel::Destructive), |_| {
            Ok(())
        })
        .unwrap();
        assert!(!saved.prompted);
        // Ошибка записи файла — ошибка сохранения.
        let err = save_access_with(None, "work", "x", &level(AccessLevel::Write), |_| {
            Err("read-only file".into())
        })
        .unwrap_err();
        assert_eq!(err, "read-only file");
    }
}
