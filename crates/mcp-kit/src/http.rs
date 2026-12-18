//! Файл настроек HTTP-сервера (`serve --http-config <файл>`) и токены доступа клиентов.
//!
//! HTTP-режим серверный (контейнер, без терминала и системного хранилища), поэтому `ui` ему
//! не нужен: все настройки лежат в одном файле TOML, который читается при запуске. Общие
//! поля разбираются здесь, поля сервиса (файл ключа, организация, регион) — в тип сервера.
//! Неизвестное поле — ошибка запуска, а не молчаливый пропуск.
//!
//! ```toml
//! listen = "0.0.0.0:8768"
//! allowed_hosts = ["play-console-mcp"]
//! access = "write"                # read | write | destructive, по умолчанию read
//! toolsets = ["apps"]             # по умолчанию — наборы сервера по умолчанию
//! tools_file = ["/etc/x/tools.toml"]
//! allow_path = ["/data"]          # по умолчанию файлы недоступны
//! timeout = 60
//! max_response_bytes = 262144
//! max_request_bytes = 1048576
//! log_level = "info"
//! key_file = "/run/secrets/key"   # поле сервиса
//!
//! [[tokens]]                      # если клиенты входят токенами доступа сервера
//! name = "ci"                     # имя для логов: [A-Za-z0-9._-], до 64 символов
//! sha256 = "<64 hex-символа>"     # SHA-256 токена; сам токен сервер не хранит
//! access = "read"                 # не выше access файла, по умолчанию read
//! toolsets = ["apps"]             # по умолчанию — toolsets файла
//! ```
//!
//! Файл может изменить и агент, поэтому, если сервер берёт учётные данные профиля из
//! системного хранилища, права из файла ограничены одобренными правами профиля
//! ([`HttpConfig::limit_to_profile`]).

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::access::{AccessError, AccessLevel, ProfileAccess};
use crate::approval::{self, ApprovalStore};
use crate::settings::{Limits, ProfileConfig};

/// Предел размера файла: в нём только настройки и хеши.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Максимальная длина имени токена.
const MAX_NAME_LEN: usize = 64;
/// Минимальная длина токена в запросе: короче — слишком мало случайности, такой токен
/// сервер не принимает, даже если его хеш есть в файле.
pub const MIN_TOKEN_LEN: usize = 32;
/// Максимальная длина токена в запросе.
pub const MAX_TOKEN_LEN: usize = 512;

/// Дополнительное поле токена с перечисленными значениями (например `google_token`).
/// Первое значение — по умолчанию.
pub type TokenOption = (&'static str, &'static [&'static str]);

/// Что есть в HTTP-режиме сервера.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpSpec {
    /// Клиенты входят токенами доступа сервера (`[[tokens]]`, хотя бы один). Без них
    /// раздел `tokens` — ошибка.
    pub tokens: bool,
    /// Дополнительные поля токена.
    pub token_options: &'static [TokenOption],
    /// Инструменты с локальными файлами доступны. Без них `allow_path` — ошибка.
    pub files: bool,
}

/// Настройки HTTP-сервера. `S` — поля сервиса (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone)]
pub struct HttpConfig<S> {
    /// Адрес; `None` — адрес сервера по умолчанию.
    pub listen: Option<SocketAddr>,
    /// Допустимые `Host`, кроме loopback.
    pub allowed_hosts: Vec<String>,
    /// Допустимые `Origin`.
    pub allowed_origins: Vec<String>,
    /// Предел тела запроса, байт; `None` — предел сервера по умолчанию.
    pub max_request_bytes: Option<usize>,
    /// Права, наборы, файлы инструментов и параметры запуска. Наборов по запросу в
    /// HTTP-режиме нет: без сессий их негде хранить.
    pub config: ProfileConfig,
    /// Токены доступа клиентов; пусто, если сервер их не использует.
    pub tokens: AccessTokens,
    /// Поля сервиса.
    pub service: S,
}

/// Общие поля файла. Поля сервиса отделяются до разбора (см. [`HttpConfig::parse`]).
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct Common {
    listen: Option<SocketAddr>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    max_request_bytes: Option<usize>,
    access: AccessLevel,
    toolsets: Vec<String>,
    tools_file: Vec<PathBuf>,
    allow_path: Vec<PathBuf>,
    timeout: Option<u64>,
    max_response_bytes: Option<usize>,
    log_level: Option<String>,
    tokens: Vec<TokenEntry>,
}

/// Имена полей [`Common`].
const COMMON_KEYS: [&str; 12] = [
    "listen",
    "allowed_hosts",
    "allowed_origins",
    "max_request_bytes",
    "access",
    "toolsets",
    "tools_file",
    "allow_path",
    "timeout",
    "max_response_bytes",
    "log_level",
    "tokens",
];

#[derive(Debug, Deserialize)]
struct TokenEntry {
    name: String,
    sha256: String,
    #[serde(default)]
    access: AccessLevel,
    #[serde(default)]
    toolsets: Option<Vec<String>>,
    #[serde(flatten)]
    options: BTreeMap<String, toml::Value>,
}

/// Ошибки файла HTTP-сервера. Тексты — для оператора, поэтому по-английски. Значений из
/// файла, кроме имён, в них нет. Причина уже в тексте, поэтому её поле называется `cause`:
/// `source` попал бы ещё и в цепочку ошибок и напечатался дважды.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("cannot read the HTTP config {}: {cause}", path.display())]
    Read {
        path: PathBuf,
        cause: std::io::Error,
    },
    #[error("the HTTP config {} is larger than {MAX_FILE_BYTES} bytes", .0.display())]
    TooLarge(PathBuf),
    #[error("invalid HTTP config{}: {reason}", at(path))]
    Invalid {
        path: Option<PathBuf>,
        reason: String,
    },
    #[error(
        "the HTTP config asks for more than profile `{profile}` allows: {cause}. Change the \
         access of the profile with `{bin} ui` or lower it in the file"
    )]
    AboveProfile {
        bin: String,
        profile: String,
        cause: AccessError,
    },
    #[error(transparent)]
    Access(#[from] AccessError),
}

fn at(path: &Option<PathBuf>) -> String {
    path.as_ref()
        .map(|path| format!(" {}", path.display()))
        .unwrap_or_default()
}

fn invalid(reason: impl Into<String>) -> HttpError {
    HttpError::Invalid {
        path: None,
        reason: reason.into(),
    }
}

impl<S: DeserializeOwned> HttpConfig<S> {
    /// Читает файл настроек.
    pub fn load(path: &Path, spec: &HttpSpec) -> Result<Self, HttpError> {
        let read = |cause| HttpError::Read {
            path: path.to_path_buf(),
            cause,
        };
        if std::fs::metadata(path).map_err(read)?.len() > MAX_FILE_BYTES {
            return Err(HttpError::TooLarge(path.to_path_buf()));
        }
        let text = std::fs::read_to_string(path).map_err(read)?;
        Self::parse(&text, spec).map_err(|err| match err {
            HttpError::Invalid { reason, .. } => HttpError::Invalid {
                path: Some(path.to_path_buf()),
                reason,
            },
            other => other,
        })
    }

    /// Разбирает настройки.
    pub fn parse(text: &str, spec: &HttpSpec) -> Result<Self, HttpError> {
        // `message` без фрагмента файла: его содержимому не место в логах.
        let toml_error = |err: toml::de::Error| invalid(err.message());
        let mut common: toml::Table = text.parse().map_err(toml_error)?;
        let service_keys: Vec<String> = common
            .keys()
            .filter(|key| !COMMON_KEYS.contains(&key.as_str()))
            .cloned()
            .collect();
        let mut service = toml::Table::new();
        for key in service_keys {
            if let Some(value) = common.remove(&key) {
                service.insert(key, value);
            }
        }
        let common: Common = common.try_into().map_err(toml_error)?;
        let service: S = service.try_into().map_err(toml_error)?;

        let limits = Limits {
            timeout: common.timeout,
            max_response_bytes: common.max_response_bytes,
            log_level: common.log_level,
        };
        limits.validate().map_err(invalid)?;
        if common.max_request_bytes == Some(0) {
            return Err(invalid("`max_request_bytes` must be greater than 0"));
        }
        if !spec.files && !common.allow_path.is_empty() {
            return Err(invalid(
                "`allow_path` is not supported: tools with local files are not available in \
                 HTTP mode",
            ));
        }
        // Относительный путь — от рабочего каталога сервера, как и у остальных полей файла.
        let allow_path = common
            .allow_path
            .iter()
            .map(|path| {
                std::path::absolute(path)
                    .map_err(|err| invalid(format!("`allow_path` {}: {err}", path.display())))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tokens = if spec.tokens {
            AccessTokens::new(common.tokens, common.access, spec.token_options)?
        } else if common.tokens.is_empty() {
            AccessTokens::default()
        } else {
            return Err(invalid(
                "`tokens` is not supported: clients send their own API token",
            ));
        };
        Ok(Self {
            listen: common.listen,
            allowed_hosts: common.allowed_hosts,
            allowed_origins: common.allowed_origins,
            max_request_bytes: common.max_request_bytes,
            config: ProfileConfig {
                access: ProfileAccess::new(common.access, allow_path).canonicalized()?,
                toolsets: common.toolsets,
                dynamic_toolsets: false,
                tools_file: common.tools_file,
                limits,
            },
            tokens,
            service,
        })
    }
}

impl<S> HttpConfig<S> {
    /// Ограничивает права правами профиля, если сервер берёт его учётные данные из
    /// системного хранилища: без этого файл обходил бы одобрение. Права сверх записанных в
    /// профиле (`configured`) — ошибка; записанные, но не одобренные — не действуют, и
    /// возвращается предупреждение для stderr. Уровни токенов понижаются вместе с правами.
    ///
    /// Вызывать до чтения [`HttpConfig::config`] и [`HttpConfig::tokens`]. `store` —
    /// [`approval::platform_store`], `None` на платформах без одобрения.
    pub fn limit_to_profile(
        &mut self,
        store: Option<&dyn ApprovalStore>,
        bin: &str,
        profile: &str,
        configured: &ProfileAccess,
    ) -> Result<Option<String>, HttpError> {
        let verified = approval::verify(store, profile, configured)?;
        let requested = &self.config.access;
        verified
            .configured
            .ensure_covers(requested)
            .map_err(|cause| HttpError::AboveProfile {
                bin: bin.to_owned(),
                profile: profile.to_owned(),
                cause,
            })?;
        let access = verified.effective.meet(requested);
        let warning = (access != *requested).then(|| {
            format!(
                "the HTTP config sets `{}` access, but only `{}` of it is approved for profile \
                 `{profile}` on this Mac; running with `{}`. Approve the access with `{bin} ui` \
                 (Touch ID or your macOS password)",
                requested.summary(),
                access.summary(),
                access.summary()
            )
        });
        self.tokens.lower_to(access.level);
        self.config.access = access;
        Ok(warning)
    }
}

/// Клиент с токеном доступа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpClient {
    /// Имя токена из файла (в логах вместо самого токена).
    pub name: String,
    pub access: AccessLevel,
    /// Наборы токена; `None` — наборы сервера.
    pub toolsets: Option<Vec<String>>,
    /// Дополнительные поля ([`HttpSpec::token_options`]): есть значения всех полей.
    pub options: BTreeMap<&'static str, &'static str>,
}

#[derive(Clone)]
struct Token {
    hash: [u8; 32],
    client: HttpClient,
}

/// Токены доступа клиентов MCP. Токен — случайная строка, которую клиент присылает в
/// `Authorization: Bearer`; это не ключ сервиса. Хранятся только SHA-256. `Debug`
/// показывает только имена.
#[derive(Clone, Default)]
pub struct AccessTokens {
    tokens: Vec<Token>,
}

impl std::fmt::Debug for AccessTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.tokens.iter().map(|t| &t.client.name))
            .finish()
    }
}

impl AccessTokens {
    fn new(
        entries: Vec<TokenEntry>,
        max_access: AccessLevel,
        options: &[TokenOption],
    ) -> Result<Self, HttpError> {
        if entries.is_empty() {
            return Err(invalid(
                "no access tokens: add at least one [[tokens]] entry with `name` and `sha256` \
                 (the SHA-256 of the token in hex)",
            ));
        }
        let mut names = HashSet::new();
        let mut hashes = HashSet::new();
        let mut tokens = Vec::with_capacity(entries.len());
        for entry in entries {
            let name = entry.name;
            let valid_name = !name.is_empty()
                && name.len() <= MAX_NAME_LEN
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if !valid_name {
                return Err(invalid(format!(
                    "token name `{name}`: use 1-{MAX_NAME_LEN} characters from A-Z, a-z, 0-9, \
                     `.`, `_`, `-`"
                )));
            }
            if !names.insert(name.clone()) {
                return Err(invalid(format!("token name `{name}` is used twice")));
            }
            let hash = parse_hash(&entry.sha256).ok_or_else(|| {
                invalid(format!(
                    "token `{name}`: `sha256` must be 64 hex characters (the SHA-256 of the \
                     token, for example from `printf %s \"$TOKEN\" | sha256sum`), not the token \
                     itself"
                ))
            })?;
            if !hashes.insert(hash) {
                return Err(invalid(format!(
                    "token `{name}`: the same `sha256` is used by another token"
                )));
            }
            if entry.access > max_access {
                return Err(invalid(format!(
                    "token `{name}` has access `{}`, but `access` of the server is \
                     `{max_access}`: raise it in the file or lower the token's access",
                    entry.access
                )));
            }
            if (entry.toolsets.as_ref())
                .is_some_and(|toolsets| toolsets.iter().all(|slug| slug.trim().is_empty()))
            {
                return Err(invalid(format!(
                    "token `{name}`: `toolsets` is empty; remove it for the server's toolsets"
                )));
            }
            tokens.push(Token {
                hash,
                client: HttpClient {
                    access: entry.access,
                    toolsets: entry.toolsets,
                    options: token_options(&name, &entry.options, options)?,
                    name,
                },
            });
        }
        Ok(Self { tokens })
    }

    /// Клиенты в порядке файла (индекс — номер токена).
    pub fn clients(&self) -> impl Iterator<Item = &HttpClient> {
        self.tokens.iter().map(|t| &t.client)
    }

    /// Номер токена по присланному значению. Длина — [`MIN_TOKEN_LEN`]..=[`MAX_TOKEN_LEN`].
    /// Хеш сравнивается со всеми записями за постоянное время: время ответа не зависит от
    /// того, совпал ли токен и какой.
    pub fn find(&self, token: &str) -> Option<usize> {
        if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token.len()) {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = None;
        for (index, entry) in self.tokens.iter().enumerate() {
            if bool::from(entry.hash.ct_eq(&digest)) {
                found = Some(index);
            }
        }
        found
    }

    fn lower_to(&mut self, level: AccessLevel) {
        for token in &mut self.tokens {
            token.client.access = token.client.access.min(level);
        }
    }
}

/// Значения дополнительных полей токена: из файла или по умолчанию.
fn token_options(
    name: &str,
    given: &BTreeMap<String, toml::Value>,
    known: &[TokenOption],
) -> Result<BTreeMap<&'static str, &'static str>, HttpError> {
    if let Some(key) = given
        .keys()
        .find(|key| !known.iter().any(|(known, _)| known == key))
    {
        return Err(invalid(format!("token `{name}`: unknown field `{key}`")));
    }
    let mut out = BTreeMap::new();
    for (key, values) in known {
        let value = match given.get(*key) {
            None => values.first().copied(),
            Some(value) => values
                .iter()
                .find(|known| value.as_str() == Some(**known))
                .copied(),
        };
        let value = value.ok_or_else(|| {
            invalid(format!(
                "token `{name}`: `{key}` must be one of: {}",
                values.join(", ")
            ))
        })?;
        out.insert(*key, value);
    }
    Ok(out)
}

fn parse_hash(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut hash = [0u8; 32];
    for (byte, pair) in hash.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::testing::MemoryStore;

    const TOKEN: &str = "test-access-token-0123456789abcdef-reader";
    const OTHER: &str = "test-access-token-0123456789abcdef-writer";

    #[derive(Debug, Default, Deserialize)]
    #[serde(default, deny_unknown_fields)]
    struct Service {
        key_file: Option<PathBuf>,
    }

    const SPEC: HttpSpec = HttpSpec {
        tokens: true,
        token_options: &[("google_token", &["server", "client"])],
        files: true,
    };
    const PLAIN: HttpSpec = HttpSpec {
        tokens: false,
        token_options: &[],
        files: false,
    };

    fn hash(token: &str) -> String {
        Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn token(name: &str, value: &str, extra: &str) -> String {
        format!(
            "\n[[tokens]]\nname = \"{name}\"\nsha256 = \"{}\"\n{extra}\n",
            hash(value)
        )
    }

    fn parse(text: &str, spec: &HttpSpec) -> Result<HttpConfig<Service>, HttpError> {
        HttpConfig::parse(text, spec)
    }

    fn error(text: &str, spec: &HttpSpec) -> String {
        parse(text, spec).unwrap_err().to_string()
    }

    #[test]
    fn common_keys_match_the_struct() {
        // Каждое имя из списка — поле структуры: иначе разбор такого поля вернул бы
        // «unknown field», а не ошибку типа.
        for key in COMMON_KEYS {
            let mut table = toml::Table::new();
            table.insert(key.into(), toml::Value::Table(toml::Table::new()));
            let err = table.try_into::<Common>().unwrap_err();
            assert!(!err.message().contains("unknown field"), "{key}: {err}");
        }
    }

    #[test]
    fn an_empty_file_is_read_only_with_defaults() {
        let config = parse("", &PLAIN).unwrap();
        assert!(config.config.access.is_read_only());
        assert_eq!(config.listen, None);
        assert_eq!(config.config, ProfileConfig::default());
        assert_eq!(config.tokens.clients().count(), 0);
    }

    #[test]
    fn reads_common_and_service_fields() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let text = format!(
            "listen = \"0.0.0.0:8768\"\nallowed_hosts = [\"mcp\"]\naccess = \"write\"\n\
             toolsets = [\"apps\"]\ntools_file = [\"/etc/tools.toml\"]\nallow_path = ['{}']\n\
             timeout = 5\nmax_response_bytes = 10\nmax_request_bytes = 20\n\
             log_level = \"info\"\nkey_file = \"/run/key\"\n{}{}",
            root.display(),
            token("reader", TOKEN, ""),
            token(
                "writer",
                OTHER,
                "access = \"write\"\ntoolsets = [\"a\"]\ngoogle_token = \"client\""
            ),
        );
        let config = parse(&text, &SPEC).unwrap();
        assert_eq!(config.listen, Some("0.0.0.0:8768".parse().unwrap()));
        assert_eq!(config.allowed_hosts, ["mcp"]);
        assert_eq!(config.max_request_bytes, Some(20));
        assert_eq!(
            config.config.access,
            ProfileAccess::new(AccessLevel::Write, vec![root])
        );
        assert_eq!(config.config.toolsets, ["apps"]);
        assert_eq!(config.config.limits.timeout, Some(5));
        assert_eq!(config.config.limits.log_level.as_deref(), Some("info"));
        assert_eq!(config.service.key_file, Some("/run/key".into()));

        let clients: Vec<&HttpClient> = config.tokens.clients().collect();
        assert_eq!(clients[0].access, AccessLevel::Read);
        assert_eq!(clients[0].options["google_token"], "server");
        assert_eq!(clients[1].toolsets, Some(vec!["a".to_owned()]));
        assert_eq!(clients[1].options["google_token"], "client");
        assert_eq!(config.tokens.find(TOKEN), Some(0));
        assert_eq!(config.tokens.find(OTHER), Some(1));
        assert_eq!(config.tokens.find(&TOKEN.to_uppercase()), None);
        // Отладочный вывод — без хешей.
        assert!(!format!("{:?}", config.tokens).contains(&hash(TOKEN)));
    }

    #[test]
    fn a_relative_directory_starts_from_the_working_directory() {
        let text = format!("allow_path = [\"src\"]\n{}", token("a", TOKEN, ""));
        let dir = std::env::current_dir().unwrap().join("src");
        assert_eq!(
            parse(&text, &SPEC).unwrap().config.access.allow_path,
            [dir.canonicalize().unwrap()]
        );
        let empty = format!("allow_path = [\"\"]\n{}", token("a", TOKEN, ""));
        assert!(error(&empty, &SPEC).contains("allow_path"));
    }

    #[test]
    fn short_tokens_are_refused_even_with_a_known_hash() {
        let config = parse(&token("short", "short", ""), &SPEC).unwrap();
        assert_eq!(config.tokens.find("short"), None);
    }

    #[test]
    fn mistakes_are_errors() {
        assert!(error("acess = \"read\"", &PLAIN).contains("unknown field"));
        assert!(error("access = \"admin\"", &PLAIN).contains("admin"));
        assert!(error("timeout = 0", &PLAIN).contains("timeout"));
        assert!(error("max_request_bytes = 0", &PLAIN).contains("max_request_bytes"));
        assert!(error("allow_path = [\"/data\"]", &PLAIN).contains("allow_path"));
        assert!(error(&token("a", TOKEN, ""), &PLAIN).contains("tokens"));
        assert!(error("", &SPEC).contains("no access tokens"));
        for (extra, part) in [
            ("access = \"write\"", "`access` of the server is `read`"),
            ("toolsets = []", "`toolsets` is empty"),
            ("toolsets = [\"\", \" \"]", "`toolsets` is empty"),
            ("google_token = \"both\"", "server, client"),
            ("google_token = 1", "server, client"),
            ("acess = \"read\"", "unknown field `acess`"),
        ] {
            let err = error(&token("a", TOKEN, extra), &SPEC);
            assert!(err.contains(part), "{err}");
        }
        let twice = format!("{}{}", token("a", TOKEN, ""), token("a", OTHER, ""));
        assert!(error(&twice, &SPEC).contains("used twice"));
        let same = format!("{}{}", token("a", TOKEN, ""), token("b", TOKEN, ""));
        assert!(error(&same, &SPEC).contains("another token"));
        assert!(error(&token("a b", TOKEN, ""), &SPEC).contains("token name"));
        // Сам токен вместо хеша: в ошибке его нет.
        let raw = format!("[[tokens]]\nname = \"a\"\nsha256 = \"{TOKEN}\"\n");
        let err = error(&raw, &SPEC);
        assert!(err.contains("64 hex") && !err.contains(TOKEN), "{err}");
        // Не hex, хотя длина верная.
        let raw = format!(
            "[[tokens]]\nname = \"a\"\nsha256 = \"{}\"\n",
            "+f".repeat(32)
        );
        assert!(error(&raw, &SPEC).contains("64 hex"));
        // Ошибка разбора не показывает содержимое файла.
        let err = error("secret_line = [oops", &PLAIN);
        assert!(!err.contains("secret_line"), "{err}");
    }

    #[test]
    fn load_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("http.toml");
        let missing = HttpConfig::<Service>::load(&path, &PLAIN).unwrap_err();
        assert!(missing.to_string().contains("http.toml"));
        assert!(std::error::Error::source(&missing).is_none());
        std::fs::write(&path, "timeout = 0").unwrap();
        let err = HttpConfig::<Service>::load(&path, &PLAIN).unwrap_err();
        assert!(err.to_string().contains("http.toml"), "{err}");
        std::fs::write(&path, "timeout = 7").unwrap();
        let config = HttpConfig::<Service>::load(&path, &PLAIN).unwrap();
        assert_eq!(config.config.limits.timeout, Some(7));
    }

    #[test]
    fn a_profile_key_caps_the_file_at_the_approved_access() {
        let text = format!(
            "access = \"write\"\n{}",
            token("writer", OTHER, "access = \"write\"")
        );
        let write = ProfileAccess::new(AccessLevel::Write, vec![]);
        let store = MemoryStore::default();

        // Не одобрено: чтение и предупреждение, токен тоже понижен.
        let mut config = parse(&text, &SPEC).unwrap();
        let warning = config
            .limit_to_profile(Some(&store), "x-mcp", "p", &write)
            .unwrap()
            .unwrap();
        assert!(warning.contains("x-mcp ui"), "{warning}");
        assert_eq!(config.config.access, ProfileAccess::read_only());
        assert_eq!(
            config.tokens.clients().next().unwrap().access,
            AccessLevel::Read
        );

        // Одобрено: права из файла, даже если профилю разрешено больше.
        store.items.borrow_mut().insert(
            "p".into(),
            ProfileAccess::new(AccessLevel::Destructive, vec![]),
        );
        let destructive = ProfileAccess::new(AccessLevel::Destructive, vec![]);
        let mut config = parse(&text, &SPEC).unwrap();
        let warning = config
            .limit_to_profile(Some(&store), "x-mcp", "p", &destructive)
            .unwrap();
        assert_eq!(warning, None);
        assert_eq!(config.config.access, write);

        // Больше, чем записано в профиле, — ошибка и без одобрения на платформе.
        for store in [None, Some(&store as &dyn ApprovalStore)] {
            let mut config = parse(&text, &SPEC).unwrap();
            let err = config
                .limit_to_profile(store, "x-mcp", "p", &ProfileAccess::read_only())
                .unwrap_err();
            assert!(err.to_string().contains("x-mcp ui"), "{err}");
        }
    }

    #[test]
    fn directories_are_capped_too_and_never_added() {
        let allowed = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let profile = ProfileAccess::new(AccessLevel::Read, vec![allowed.path().to_path_buf()]);
        let text = |path: &Path| {
            format!(
                "allow_path = ['{}']\n{}",
                path.display(),
                token("a", TOKEN, "")
            )
        };
        let mut config = parse(&text(other.path()), &SPEC).unwrap();
        assert!(matches!(
            config.limit_to_profile(None, "x", "p", &profile),
            Err(HttpError::AboveProfile { .. })
        ));
        let mut config = parse(&text(allowed.path()), &SPEC).unwrap();
        config.limit_to_profile(None, "x", "p", &profile).unwrap();
        assert_eq!(config.config.access.allow_path.len(), 1);
        // Каталоги профиля сами по себе в HTTP-режим не попадают.
        let mut config = parse(&token("a", TOKEN, ""), &SPEC).unwrap();
        config.limit_to_profile(None, "x", "p", &profile).unwrap();
        assert!(config.config.access.allow_path.is_empty());
    }
}
