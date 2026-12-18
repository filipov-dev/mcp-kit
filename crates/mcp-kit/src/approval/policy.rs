//! Одобрение произвольной политики профиля: значение сервиса целиком в системном хранилище.
//!
//! Права профиля ([`crate::access`]) живут в `profiles.toml`, а в Keychain лежит только их
//! одобренная копия. Политика здесь — другое: у неё нет файла, она хранится целиком в
//! системном хранилище, и сервер читает её только оттуда. Меняет её TUI сервера; агент с
//! доступом к shell не расширит её правкой файлов. Пример — политика выдачи писем
//! mail-mcp: режим (`rules` или `all`) и разрешающие правила.
//!
//! Тип политики реализует [`Approvable`]: минимальное значение ([`Approvable::minimal`]) и
//! сравнение «новое шире старого» ([`Approvable::widens`]). Запись — сервис
//! `<бинарник>.<kind>` (например `mail-mcp.policy`), учётная запись — имя профиля,
//! значение — политика в JSON. Вид `access` занят одобренными правами
//! (`<бинарник>.access`) и для политики запрещён.
//!
//! Правила сохранения ([`save_policy`]):
//! - новое значение не шире сохранённого — сохраняется без запроса (сужать можно всегда);
//! - шире — сначала подтверждение владельца ([`Presence`]: Touch ID или пароль
//!   пользователя macOS); отказ — [`ApprovalError::Denied`], сохранённое не меняется;
//! - сохранённого нет или его не прочитать — сравнение идёт с минимальным значением.
//!
//! Правила чтения ([`load_policy`]): нет записи, хранилище недоступно или запись не
//! разбирается — действует минимальное значение, а [`Loaded::state`] говорит почему.
//! Так сбой хранилища никогда не расширяет политику.
//!
//! macOS: запись в Keychain создаётся с доступом для нашего бинарника и читается без
//! системных окон, поэтому запись, созданная другой программой, не действует (см.
//! [`super::keychain`]); повышение — только с подтверждением. Linux и Windows: подтверждения нет ([`super::platform_presence`]
//! возвращает `None`), значение просто сохраняется в Secret Service или Credential
//! Manager и читается оттуда же. Эти хранилища не привязывают запись к приложению:
//! процесс того же пользователя может её переписать, поэтому там политика защищает от
//! правки файлов, но не от агента, который сам ходит в системное хранилище. Если Secret
//! Service не запущен (Linux без графического сеанса), чтение даёт минимальное значение,
//! а сохранение — ошибку.

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{ApprovalError, ApproveOutcome, Presence, platform_presence};

/// Политика профиля, которую одобряет владелец.
///
/// Значение сериализуется в JSON (serde); формат — забота сервера. Поля, которых нет в
/// старой записи, лучше помечать `#[serde(default)]`, иначе после обновления сервера
/// старая запись перестанет разбираться и сработает минимальное значение.
pub trait Approvable: Serialize + DeserializeOwned {
    /// Минимальное значение: то, что действует без одобрения и при любом сбое
    /// хранилища. Для mail-mcp — режим `rules` без правил (не выдаётся ничего).
    fn minimal() -> Self;

    /// Даёт ли это значение что-то сверх `previous`. `true` — сохранение требует
    /// подтверждения владельца. Сомневаетесь — возвращайте `true`: лишний запрос
    /// безопаснее молчаливого расширения.
    fn widens(&self, previous: &Self) -> bool;

    /// Минимально ли значение: сохраняется без запроса, даже если сохранённого нет.
    /// По умолчанию — не шире [`Approvable::minimal`].
    fn is_minimal(&self) -> bool {
        !self.widens(&Self::minimal())
    }

    /// Что разрешает значение, для системного запроса. macOS показывает запрос как
    /// «`<бинарник> is trying to allow <summary> for <what>`», поэтому текст читается после
    /// «allow», по-английски: `reading all mail`, `reading mail by 3 rules`.
    fn summary(&self) -> String;
}

/// Где хранится политика: сырой JSON по имени профиля. Сервис (`<бинарник>.<kind>`)
/// задаёт само хранилище.
pub trait PolicyStore {
    /// Сохранённое значение профиля; `None`, если записи нет.
    fn load(&self, profile: &str) -> Result<Option<String>, ApprovalError>;
    /// Сохраняет значение профиля.
    fn save(&self, profile: &str, value: &str) -> Result<(), ApprovalError>;
    /// Удаляет запись профиля; отсутствие записи — не ошибка.
    fn remove(&self, profile: &str) -> Result<(), ApprovalError>;
}

/// Политика в системном хранилище (Keychain, Secret Service, Credential Manager):
/// сервис `<бинарник>.<kind>`, учётная запись — профиль.
#[derive(Debug, Clone)]
pub struct KeyringPolicyStore {
    service: String,
}

impl KeyringPolicyStore {
    /// Хранилище политики вида `kind` бинарника `bin`. `kind` — строчные латинские буквы,
    /// цифры, `-` и `_`; `access` занят одобренными правами.
    pub fn new(bin: &str, kind: &str) -> Result<Self, ApprovalError> {
        check_kind(kind)?;
        Ok(Self::with_service(format!("{bin}.{kind}")))
    }

    /// Хранилище с готовым именем сервиса: для одобренных прав (`<бинарник>.access`).
    pub(crate) fn with_service(service: String) -> Self {
        Self { service }
    }

    /// Имя сервиса в системном хранилище (для `ui` и документации).
    pub fn service(&self) -> &str {
        &self.service
    }

    #[cfg(not(target_os = "macos"))]
    fn entry(&self, profile: &str) -> Result<keyring::Entry, ApprovalError> {
        keyring::Entry::new(&self.service, profile).map_err(store_error)
    }
}

/// macOS: Keychain без системных окон (см. [`super::keychain`]).
#[cfg(target_os = "macos")]
impl PolicyStore for KeyringPolicyStore {
    fn load(&self, profile: &str) -> Result<Option<String>, ApprovalError> {
        super::keychain::load(&self.service, profile)
    }

    fn save(&self, profile: &str, value: &str) -> Result<(), ApprovalError> {
        super::keychain::save(&self.service, profile, value)
    }

    fn remove(&self, profile: &str) -> Result<(), ApprovalError> {
        super::keychain::remove(&self.service, profile)
    }
}

#[cfg(not(target_os = "macos"))]
impl PolicyStore for KeyringPolicyStore {
    fn load(&self, profile: &str) -> Result<Option<String>, ApprovalError> {
        match self.entry(profile)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(store_error(err)),
        }
    }

    fn save(&self, profile: &str, value: &str) -> Result<(), ApprovalError> {
        self.entry(profile)?
            .set_password(value)
            .map_err(store_error)
    }

    fn remove(&self, profile: &str) -> Result<(), ApprovalError> {
        match self.entry(profile)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(store_error(err)),
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn store_error(err: keyring::Error) -> ApprovalError {
    ApprovalError::Store(err.to_string())
}

/// Проверяет вид политики: имя сервиса не должно совпасть с записью прав или выйти за
/// пределы `<бинарник>.<kind>`.
fn check_kind(kind: &str) -> Result<(), ApprovalError> {
    let valid = !kind.is_empty()
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid || kind == "access" {
        return Err(ApprovalError::InvalidKind(kind.to_owned()));
    }
    Ok(())
}

/// Хранилище политики этой платформы. `bin` — имя бинарника (`mail-mcp`), `kind` — вид
/// политики (`policy`).
pub fn platform_policy_store(bin: &str, kind: &str) -> Result<KeyringPolicyStore, ApprovalError> {
    KeyringPolicyStore::new(bin, kind)
}

/// Почему действует то значение, что в [`Loaded::value`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyState {
    /// Значение прочитано из хранилища.
    Stored,
    /// Записи нет: действует минимальное значение.
    Missing,
    /// Запись не прочитать (хранилище заблокировано или недоступно, доступ отклонён,
    /// запись не разбирается): действует минимальное значение.
    Unavailable(String),
}

/// Действующая политика профиля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded<T> {
    /// Действующее значение: сохранённое или минимальное.
    pub value: T,
    /// Откуда оно.
    pub state: PolicyState,
}

impl<T> Loaded<T> {
    /// Сообщение для stderr, если действует минимальное значение. `kind` — вид политики
    /// для текста (`policy`), `bin` — имя бинарника для подсказки.
    pub fn warning(&self, bin: &str, kind: &str, profile: &str) -> Option<String> {
        match &self.state {
            PolicyState::Stored => None,
            PolicyState::Missing => Some(format!(
                "profile `{profile}` has no approved {kind} on this computer; \
                 using the minimal one. Set it with `{bin} ui`"
            )),
            PolicyState::Unavailable(reason) => Some(format!(
                "cannot read the approved {kind} of profile `{profile}` from the system \
                 keychain ({reason}); using the minimal one. Set it again with `{bin} ui`"
            )),
        }
    }
}

/// Читает сохранённое значение. `Ok(None)` — записи нет; ошибка — хранилище недоступно
/// или запись не разбирается ([`ApprovalError::MalformedPolicy`]).
pub fn read_policy<T: Approvable>(
    store: &dyn PolicyStore,
    profile: &str,
) -> Result<Option<T>, ApprovalError> {
    let Some(json) = store.load(profile)? else {
        return Ok(None);
    };
    serde_json::from_str(&json)
        .map(Some)
        .map_err(|err| ApprovalError::MalformedPolicy(err.to_string()))
}

/// Действующая политика профиля `profile` из хранилища `store`: при любой ошибке —
/// минимальное значение.
pub fn load_policy_with<T: Approvable>(store: &dyn PolicyStore, profile: &str) -> Loaded<T> {
    match read_policy(store, profile) {
        Ok(Some(value)) => Loaded {
            value,
            state: PolicyState::Stored,
        },
        Ok(None) => Loaded {
            value: T::minimal(),
            state: PolicyState::Missing,
        },
        Err(err) => Loaded {
            value: T::minimal(),
            state: PolicyState::Unavailable(err.to_string()),
        },
    }
}

/// Действующая политика вида `kind` профиля `profile` бинарника `bin` из системного
/// хранилища (см. [`load_policy_with`]). Неверный `kind` — тоже минимальное значение.
pub fn load_policy<T: Approvable>(bin: &str, kind: &str, profile: &str) -> Loaded<T> {
    match platform_policy_store(bin, kind) {
        Ok(store) => load_policy_with(&store, profile),
        Err(err) => Loaded {
            value: T::minimal(),
            state: PolicyState::Unavailable(err.to_string()),
        },
    }
}

/// Сохраняет политику профиля. Если она шире сохранённой (или сохранённой нет, её не
/// прочитать, и новое значение не минимально), сначала спрашивает владельца через
/// `presence`; отказ — [`ApprovalError::Denied`], сохранённое не меняется. `presence` —
/// `None` на платформах без подтверждения: тогда значение сохраняется без запроса.
///
/// `what` — чья это политика для текста запроса, например `mail-mcp profile "work"`.
pub fn save_policy_with<T: Approvable>(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    what: &str,
    value: &T,
) -> Result<ApproveOutcome, ApprovalError> {
    let json = serde_json::to_string(value).map_err(|err| ApprovalError::Store(err.to_string()))?;
    // Нечитаемое значение — как отсутствующее: расширение тогда только с подтверждением.
    let widens = match read_policy::<T>(store, profile).ok().flatten() {
        Some(current) => value.widens(&current),
        None => !value.is_minimal(),
    };
    let outcome = match presence {
        Some(presence) if widens => {
            presence.confirm(&format!("allow {} for {what}", value.summary()))?;
            ApproveOutcome::SavedAfterPrompt
        }
        _ => ApproveOutcome::SavedWithoutPrompt,
    };
    store.save(profile, &json)?;
    Ok(outcome)
}

/// Сохраняет политику вида `kind` профиля `profile` бинарника `bin` в системное хранилище
/// так, как это делает TUI сервера: на macOS расширение просит Touch ID или пароль, на
/// Linux и Windows значение сохраняется без запроса (см. [`save_policy_with`]).
pub fn save_policy<T: Approvable>(
    bin: &str,
    kind: &str,
    profile: &str,
    value: &T,
) -> Result<ApproveOutcome, ApprovalError> {
    let store = platform_policy_store(bin, kind)?;
    let presence = platform_presence();
    let what = format!("{bin} profile \"{profile}\"");
    save_policy_with(&store, presence.as_deref(), profile, &what, value)
}

/// Удаляет политику вида `kind` профиля `profile`: дальше действует минимальное значение.
/// Подтверждения не требует — это только сужение.
pub fn remove_policy(bin: &str, kind: &str, profile: &str) -> Result<(), ApprovalError> {
    platform_policy_store(bin, kind)?.remove(profile)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::approval::testing::{FakePresence, MemoryPolicyStore};

    /// Политика вроде mail-mcp: `all` — всё, иначе только перечисленные правила.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Mail {
        all: bool,
        #[serde(default)]
        rules: Vec<String>,
    }

    impl Mail {
        fn rules(rules: &[&str]) -> Self {
            Self {
                all: false,
                rules: rules.iter().map(|r| (*r).to_owned()).collect(),
            }
        }
        fn all() -> Self {
            Self {
                all: true,
                rules: vec![],
            }
        }
    }

    impl Approvable for Mail {
        fn minimal() -> Self {
            Self::rules(&[])
        }
        fn widens(&self, previous: &Self) -> bool {
            if previous.all {
                return false;
            }
            self.all || self.rules.iter().any(|r| !previous.rules.contains(r))
        }
        fn summary(&self) -> String {
            if self.all {
                "reading all mail".into()
            } else {
                format!("reading mail by {} rules", self.rules.len())
            }
        }
    }

    const WHAT: &str = "mail-mcp profile \"work\"";

    fn save(
        store: &MemoryPolicyStore,
        presence: &FakePresence,
        value: &Mail,
    ) -> Result<ApproveOutcome, ApprovalError> {
        save_policy_with(store, Some(presence), "work", WHAT, value)
    }

    #[test]
    fn widening_asks_the_owner() {
        let store = MemoryPolicyStore::default();
        let presence = FakePresence::new(true);
        let outcome = save(&store, &presence, &Mail::rules(&["a"])).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedAfterPrompt);
        assert_eq!(presence.asked.get(), 1);
        assert_eq!(
            presence.reason.borrow().as_str(),
            "allow reading mail by 1 rules for mail-mcp profile \"work\""
        );
        let outcome = save(&store, &presence, &Mail::all()).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedAfterPrompt);
        assert_eq!(presence.asked.get(), 2);
        let loaded = load_policy_with::<Mail>(&store, "work");
        assert_eq!(loaded.state, PolicyState::Stored);
        assert_eq!(loaded.value, Mail::all());
        assert!(loaded.warning("mail-mcp", "policy", "work").is_none());
    }

    #[test]
    fn a_denied_prompt_saves_nothing() {
        let store = MemoryPolicyStore::default();
        let denied = FakePresence::new(false);
        let err = save(&store, &denied, &Mail::rules(&["a"])).unwrap_err();
        assert!(matches!(err, ApprovalError::Denied(_)));
        assert_eq!(read_policy::<Mail>(&store, "work").unwrap(), None);

        let allowed = FakePresence::new(true);
        save(&store, &allowed, &Mail::rules(&["a"])).unwrap();
        let err = save(&store, &denied, &Mail::rules(&["a", "b"])).unwrap_err();
        assert!(matches!(err, ApprovalError::Denied(_)));
        assert_eq!(
            read_policy::<Mail>(&store, "work").unwrap(),
            Some(Mail::rules(&["a"]))
        );
    }

    #[test]
    fn narrowing_needs_no_prompt() {
        let store = MemoryPolicyStore::default();
        save(&store, &FakePresence::new(true), &Mail::all()).unwrap();
        let denied = FakePresence::new(false);
        let outcome = save(&store, &denied, &Mail::rules(&["a", "b"])).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedWithoutPrompt);
        let outcome = save(&store, &denied, &Mail::rules(&["b"])).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedWithoutPrompt);
        assert_eq!(denied.asked.get(), 0);
        assert_eq!(
            load_policy_with::<Mail>(&store, "work").value,
            Mail::rules(&["b"])
        );
    }

    #[test]
    fn the_minimal_value_needs_no_prompt_even_without_a_stored_one() {
        let store = MemoryPolicyStore::default();
        let denied = FakePresence::new(false);
        let outcome = save(&store, &denied, &Mail::minimal()).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedWithoutPrompt);
        assert_eq!(denied.asked.get(), 0);
        assert_eq!(
            read_policy::<Mail>(&store, "work").unwrap(),
            Some(Mail::minimal())
        );
    }

    #[test]
    fn without_presence_the_value_is_saved_as_is() {
        // Linux и Windows: подтверждения нет, значение просто сохраняется.
        let store = MemoryPolicyStore::default();
        let outcome = save_policy_with(&store, None, "work", WHAT, &Mail::all()).unwrap();
        assert_eq!(outcome, ApproveOutcome::SavedWithoutPrompt);
        assert_eq!(load_policy_with::<Mail>(&store, "work").value, Mail::all());
    }

    #[test]
    fn a_missing_value_falls_back_to_the_minimal_one() {
        let store = MemoryPolicyStore::default();
        let loaded = load_policy_with::<Mail>(&store, "work");
        assert_eq!(loaded.state, PolicyState::Missing);
        assert_eq!(loaded.value, Mail::minimal());
        let warning = loaded.warning("mail-mcp", "policy", "work").unwrap();
        assert!(warning.contains("mail-mcp ui"), "{warning}");
    }

    #[test]
    fn a_malformed_value_falls_back_to_the_minimal_one() {
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"{"all": "yes"}"#.into());
        assert!(matches!(
            read_policy::<Mail>(&store, "work"),
            Err(ApprovalError::MalformedPolicy(_))
        ));
        let loaded = load_policy_with::<Mail>(&store, "work");
        assert!(matches!(loaded.state, PolicyState::Unavailable(_)));
        assert_eq!(loaded.value, Mail::minimal());
        let warning = loaded.warning("mail-mcp", "policy", "work").unwrap();
        assert!(warning.contains("mail-mcp ui"), "{warning}");

        // Испорченная запись не служит базой для сравнения: расширение — с запросом.
        let denied = FakePresence::new(false);
        assert!(save(&store, &denied, &Mail::rules(&["a"])).is_err());
        assert_eq!(denied.asked.get(), 1);
        // А минимальное значение её чинит без запроса.
        save(&store, &denied, &Mail::minimal()).unwrap();
        assert_eq!(
            load_policy_with::<Mail>(&store, "work").state,
            PolicyState::Stored
        );
    }

    #[test]
    fn a_broken_store_falls_back_to_the_minimal_one() {
        let store = MemoryPolicyStore {
            broken: true,
            ..Default::default()
        };
        let loaded = load_policy_with::<Mail>(&store, "work");
        assert!(matches!(loaded.state, PolicyState::Unavailable(_)));
        assert_eq!(loaded.value, Mail::minimal());
        let allowed = FakePresence::new(true);
        assert!(matches!(
            save(&store, &allowed, &Mail::all()),
            Err(ApprovalError::Store(_))
        ));
        assert_eq!(allowed.asked.get(), 1);
    }

    #[test]
    fn values_are_per_profile() {
        let store = MemoryPolicyStore::default();
        save(&store, &FakePresence::new(true), &Mail::all()).unwrap();
        assert_eq!(
            load_policy_with::<Mail>(&store, "other").state,
            PolicyState::Missing
        );
    }

    #[test]
    fn kinds_do_not_clash_with_the_access_approval() {
        let store = KeyringPolicyStore::new("mail-mcp", "policy").unwrap();
        assert_eq!(store.service(), "mail-mcp.policy");
        for bad in ["access", "", "Policy", "a.b", "a/b", "a b"] {
            assert!(
                matches!(
                    KeyringPolicyStore::new("mail-mcp", bad),
                    Err(ApprovalError::InvalidKind(_))
                ),
                "{bad:?}"
            );
        }
        // Неверный вид при чтении — минимальное значение, а не паника.
        let loaded = load_policy::<Mail>("mail-mcp", "access", "work");
        assert!(matches!(loaded.state, PolicyState::Unavailable(_)));
        assert_eq!(loaded.value, Mail::minimal());
    }
}
