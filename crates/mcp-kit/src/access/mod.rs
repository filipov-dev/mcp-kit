//! Права профиля: уровень доступа, каталоги для локальных файлов и разрешения сервиса.
//!
//! Источник прав — настройки профиля (`profiles.toml` сервера), меняет их только
//! `<бинарник> ui`. Флагов, которые задают, расширяют или сужают права, у серверов нет
//! (см. [`crate::removed`]): регистрация сервера в MCP-клиенте, которую агент может
//! прочитать и переписать, на права не влияет.
//!
//! Пути сравниваются после [`std::fs::canonicalize`]: иначе каталог внутри разрешённого,
//! который на деле символическая ссылка наружу, расширил бы доступ.

pub mod agent;
pub mod bindings;
#[cfg(unix)]
pub mod gate;
pub mod groups;
pub mod registry;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Уровень доступа сервера. Порядок значим: каждый следующий включает предыдущие.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum AccessLevel {
    /// Только чтение.
    #[default]
    Read,
    /// Создание и изменение данных.
    Write,
    /// Удаление и действия с последствиями для пользователей сервиса.
    Destructive,
}

impl AccessLevel {
    /// Все уровни по возрастанию.
    pub const ALL: [AccessLevel; 3] = [Self::Read, Self::Write, Self::Destructive];

    /// Разрешает ли этот уровень операцию с уровнем `required`.
    pub fn allows(self, required: AccessLevel) -> bool {
        required <= self
    }

    /// Имя уровня: `read`, `write` или `destructive`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
        }
    }

    /// Уровень из пары полей `allow_write` / `allow_destructive` (как они лежат в
    /// `profiles.toml`): удаление подразумевает запись.
    pub fn from_flags(allow_write: bool, allow_destructive: bool) -> Self {
        if allow_destructive {
            Self::Destructive
        } else if allow_write {
            Self::Write
        } else {
            Self::Read
        }
    }

    /// Пара полей `(allow_write, allow_destructive)` для записи в `profiles.toml`.
    pub fn to_flags(self) -> (bool, bool) {
        match self {
            Self::Read => (false, false),
            Self::Write => (true, false),
            Self::Destructive => (true, true),
        }
    }
}

impl fmt::Display for AccessLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccessLevel {
    type Err = AccessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "destructive" => Ok(Self::Destructive),
            other => Err(AccessError::UnknownLevel(other.to_owned())),
        }
    }
}

/// Значение включённого разрешения-переключателя (см. [`ProfileAccess::grants`]).
pub const GRANT_ON: &str = "on";

/// Права профиля: то, что ограничивает доступ агента и на macOS требует одобрения
/// владельца ([`crate::approval`]).
///
/// Наборы инструментов и файлы пользовательских инструментов сюда не входят: они не
/// ограничивают доступ (`api_request` вызывает любую операцию в пределах уровня, а
/// пользовательский инструмент не может превысить уровень). Они в
/// [`crate::settings::ProfileConfig`].
///
/// Одобренная копия прав хранится в этом же формате. Новые поля — только необязательные и
/// пустые по умолчанию: иначе после обновления перестанут разбираться прежние одобрения.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileAccess {
    /// Уровень доступа.
    pub level: AccessLevel,
    /// Каталоги, где инструментам можно читать и сохранять файлы, кроме рабочего и
    /// временного. Абсолютные пути.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_path: Vec<PathBuf>,
    /// Разрешения сервиса сверх уровня: ключ и значение. У переключателя значение —
    /// [`GRANT_ON`], у текстового — сам текст (например адрес API). Нет ключа — разрешения
    /// нет: сервер ведёт себя как по умолчанию.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<String, String>,
}

impl ProfileAccess {
    /// Права только на чтение без каталогов и разрешений: то, что не требует одобрения.
    pub fn read_only() -> Self {
        Self::default()
    }

    /// Права без разрешений сервиса.
    pub fn new(level: AccessLevel, allow_path: Vec<PathBuf>) -> Self {
        Self {
            level,
            allow_path,
            grants: BTreeMap::new(),
        }
    }

    /// Добавляет включённое разрешение-переключатель, если `on`.
    pub fn with_switch(mut self, key: &str, on: bool) -> Self {
        self.set_grant(key, on.then_some(GRANT_ON));
        self
    }

    /// Добавляет текстовое разрешение, если оно задано.
    pub fn with_text(mut self, key: &str, value: Option<&str>) -> Self {
        self.set_grant(key, value);
        self
    }

    /// Включён ли переключатель `key`.
    pub fn switch(&self, key: &str) -> bool {
        self.text(key) == Some(GRANT_ON)
    }

    /// Значение разрешения `key`.
    pub fn text(&self, key: &str) -> Option<&str> {
        self.grants.get(key).map(String::as_str)
    }

    /// Задаёт разрешение; `None` или пустая строка удаляют его.
    pub fn set_grant(&mut self, key: &str, value: Option<&str>) {
        match value.filter(|value| !value.is_empty()) {
            Some(value) => {
                self.grants.insert(key.to_owned(), value.to_owned());
            }
            None => {
                self.grants.remove(key);
            }
        }
    }

    /// Нет ничего сверх чтения: одобрять нечего.
    pub fn is_read_only(&self) -> bool {
        self.level == AccessLevel::Read && self.allow_path.is_empty() && self.grants.is_empty()
    }

    /// Пути, приведённые к каноническому виду, без повторов и по порядку. Несуществующий
    /// путь остаётся лексически нормализованным: он ничего не разрешает, пока его нет, но
    /// и пропадать из настроек молча не должен. Относительный путь — ошибка.
    pub fn canonicalized(&self) -> Result<Self, AccessError> {
        let mut paths = self
            .allow_path
            .iter()
            .map(|path| canonical_path(path))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort();
        paths.dedup();
        Ok(Self {
            level: self.level,
            allow_path: paths,
            grants: self.grants.clone(),
        })
    }

    /// Включают ли эти права права `other` (см. [`ProfileAccess::ensure_covers`]).
    pub fn covers(&self, other: &ProfileAccess) -> bool {
        self.ensure_covers(other).is_ok()
    }

    /// Проверяет, что эти права включают права `other`: уровень не ниже, каждый каталог
    /// `other` лежит внутри одного из наших, каждое разрешение `other` есть и у нас с тем
    /// же значением. Ошибка — первое, чего не хватает. Оба набора должны быть
    /// канонизированы.
    pub fn ensure_covers(&self, other: &ProfileAccess) -> Result<(), AccessError> {
        if other.level > self.level {
            return Err(AccessError::LevelAboveProfile {
                requested: other.level,
                allowed: self.level,
            });
        }
        if let Some(path) = other.allow_path.iter().find(|path| !self.covers_path(path)) {
            return Err(AccessError::PathOutsideProfile(path.clone()));
        }
        if let Some((key, value)) = other
            .grants
            .iter()
            .find(|(key, value)| self.grants.get(*key) != Some(value))
        {
            return Err(AccessError::GrantOutsideProfile(grant_text(key, value)));
        }
        Ok(())
    }

    /// Пересечение прав: меньший уровень, те каталоги `other`, что лежат внутри наших, и
    /// разрешения `other`, которые есть и у нас с тем же значением. Оба набора должны быть
    /// канонизированы.
    pub fn meet(&self, other: &ProfileAccess) -> ProfileAccess {
        ProfileAccess {
            level: self.level.min(other.level),
            allow_path: other
                .allow_path
                .iter()
                .filter(|path| self.covers_path(path))
                .cloned()
                .collect(),
            grants: other
                .grants
                .iter()
                .filter(|(key, value)| self.grants.get(*key) == Some(value))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        }
    }

    fn covers_path(&self, path: &Path) -> bool {
        self.allow_path.iter().any(|root| path.starts_with(root))
    }

    /// Разрешения сервиса для людей: `secret values`, `base url https://…`.
    pub fn grant_texts(&self) -> Vec<String> {
        self.grants
            .iter()
            .map(|(key, value)| grant_text(key, value))
            .collect()
    }

    /// Краткое описание для сообщений и TUI: `write, 2 extra directories, secret values`.
    pub fn summary(&self) -> String {
        let mut parts = vec![self.level.to_string()];
        match self.allow_path.len() {
            0 => {}
            1 => parts.push("1 extra directory".into()),
            n => parts.push(format!("{n} extra directories")),
        }
        parts.extend(self.grant_texts());
        parts.join(", ")
    }
}

/// Разрешение для людей: ключ `base_url` показывается как `base url`.
fn grant_text(key: &str, value: &str) -> String {
    let key = key.replace('_', " ");
    if value == GRANT_ON {
        key
    } else {
        format!("{key} {value}")
    }
}

/// Канонический путь: через файловую систему, если путь есть, иначе лексически.
fn canonical_path(path: &Path) -> Result<PathBuf, AccessError> {
    if !path.is_absolute() {
        return Err(AccessError::RelativePath(path.to_path_buf()));
    }
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(lexical_normalize(path)),
        Err(source) => Err(AccessError::Path {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Убирает `.` и `..` без обращения к файловой системе.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Ошибки прав. Тексты — для пользователя CLI и агента, поэтому по-английски.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error("`{requested}` access is above the access of the profile (`{allowed}`)")]
    LevelAboveProfile {
        requested: AccessLevel,
        allowed: AccessLevel,
    },
    #[error("{} is not inside a directory allowed by the profile", .0.display())]
    PathOutsideProfile(PathBuf),
    #[error("the profile does not allow `{0}`")]
    GrantOutsideProfile(String),
    #[error("allowed directory {} must be an absolute path", .0.display())]
    RelativePath(PathBuf),
    #[error("cannot resolve allowed directory {}: {source}", path.display())]
    Path { path: PathBuf, source: io::Error },
    #[error("unknown access level `{0}` (expected read, write or destructive)")]
    UnknownLevel(String),
}

/// Каталог с правами 0700: создаёт, если его нет; существующий не перетирает. Файлы
/// рядом (списки агентов, реестр групп) пишут в него через [`std::fs`], права файлов
/// выставляет `tempfile` (0600).
pub(crate) fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::fs;
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("failed to create {}", dir.display())),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(dir)?.permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(dir, permissions)
            .with_context(|| format!("failed to restrict {}", dir.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn levels_are_ordered_and_round_trip_through_flags() {
        assert!(AccessLevel::Destructive.allows(AccessLevel::Write));
        assert!(!AccessLevel::Read.allows(AccessLevel::Write));
        for level in AccessLevel::ALL {
            let (write, destructive) = level.to_flags();
            assert_eq!(AccessLevel::from_flags(write, destructive), level);
            assert_eq!(level.as_str().parse::<AccessLevel>().unwrap(), level);
        }
        // Удаление без записи — всё равно удаление (так было в серверах и раньше).
        assert_eq!(
            AccessLevel::from_flags(false, true),
            AccessLevel::Destructive
        );
    }

    #[test]
    fn ensure_covers_names_what_is_missing() {
        let root = dir();
        let other = dir();
        let profile = ProfileAccess::new(AccessLevel::Write, vec![root.path().to_path_buf()])
            .with_switch("secret_values", true)
            .canonicalized()
            .unwrap();
        let check = |access: ProfileAccess| profile.ensure_covers(&access.canonicalized().unwrap());

        let inner = root.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        check(ProfileAccess::new(AccessLevel::Read, vec![inner])).unwrap();
        let err = check(ProfileAccess::new(AccessLevel::Destructive, vec![])).unwrap_err();
        assert!(matches!(
            err,
            AccessError::LevelAboveProfile {
                requested: AccessLevel::Destructive,
                allowed: AccessLevel::Write
            }
        ));
        // `..` не выводит наружу: путь нормализуется до сравнения.
        for path in [other.path().to_path_buf(), root.path().join("..").join("x")] {
            assert!(matches!(
                check(ProfileAccess::new(AccessLevel::Read, vec![path])),
                Err(AccessError::PathOutsideProfile(_))
            ));
        }
        let err =
            check(ProfileAccess::read_only().with_text("base_url", Some("https://example.com")))
                .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the profile does not allow `base url https://example.com`"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_inside_a_profile_path_does_not_widen_access() {
        let root = dir();
        let other = dir();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(other.path(), &link).unwrap();
        let profile = ProfileAccess::new(AccessLevel::Read, vec![root.path().to_path_buf()])
            .canonicalized()
            .unwrap();
        let requested = ProfileAccess::new(AccessLevel::Read, vec![link])
            .canonicalized()
            .unwrap();
        assert!(!profile.covers(&requested));
        assert!(profile.meet(&requested).allow_path.is_empty());
    }

    #[test]
    fn relative_paths_are_rejected() {
        let access = ProfileAccess::new(AccessLevel::Read, vec![PathBuf::from("relative")]);
        assert!(matches!(
            access.canonicalized(),
            Err(AccessError::RelativePath(_))
        ));
    }

    #[test]
    fn grants_are_access_with_exact_values() {
        let on = ProfileAccess::read_only()
            .with_switch("secret_values", true)
            .with_text("base_url", Some("https://a.example"));
        assert!(!on.is_read_only());
        assert!(on.switch("secret_values"));
        assert_eq!(on.text("base_url"), Some("https://a.example"));
        assert_eq!(
            on.summary(),
            "read, base url https://a.example, secret values"
        );
        let other = ProfileAccess::read_only()
            .with_switch("secret_values", true)
            .with_text("base_url", Some("https://b.example"));
        assert!(!on.covers(&other));
        assert_eq!(
            on.meet(&other),
            ProfileAccess::read_only().with_switch("secret_values", true)
        );
        let off = on
            .clone()
            .with_switch("secret_values", false)
            .with_text("base_url", Some(""));
        assert!(off.is_read_only());
    }

    #[test]
    fn covers_and_meet() {
        let root = dir();
        let inner = root.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        let other = dir();
        let wide = ProfileAccess::new(AccessLevel::Destructive, vec![root.path().to_path_buf()])
            .canonicalized()
            .unwrap();
        let narrow_access = ProfileAccess::new(AccessLevel::Write, vec![inner.clone()])
            .canonicalized()
            .unwrap();
        let foreign = ProfileAccess::new(
            AccessLevel::Write,
            vec![inner.clone(), other.path().to_path_buf()],
        )
        .canonicalized()
        .unwrap();

        assert!(wide.covers(&narrow_access));
        assert!(!narrow_access.covers(&wide));
        assert!(!wide.covers(&foreign));
        assert!(wide.covers(&ProfileAccess::read_only()));

        let met = wide.meet(&foreign);
        assert_eq!(met.level, AccessLevel::Write);
        assert_eq!(met.allow_path, vec![inner.canonicalize().unwrap()]);
    }

    #[test]
    fn serializes_compactly() {
        let access = ProfileAccess::new(AccessLevel::Write, vec![]);
        assert_eq!(
            serde_json::to_string(&access).unwrap(),
            r#"{"level":"write"}"#
        );
        let back: ProfileAccess = serde_json::from_str(r#"{"level":"destructive"}"#).unwrap();
        assert_eq!(back.level, AccessLevel::Destructive);
        assert!(serde_json::from_str::<ProfileAccess>(r#"{"level":"admin"}"#).is_err());
        // Одобрения прежних версий (без разрешений) разбираются и ничего не добавляют.
        let old: ProfileAccess =
            serde_json::from_str(r#"{"level":"write","allow_path":["/data"]}"#).unwrap();
        assert_eq!(
            old,
            ProfileAccess::new(AccessLevel::Write, vec!["/data".into()])
        );
    }
}
