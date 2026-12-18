//! Настройки профиля, которые меняет `<бинарник> ui`.
//!
//! [`ProfileConfig`] — всё, чем настраивается `serve` через stdio: права (на macOS с
//! одобрением, [`crate::approval`]), наборы и файлы инструментов и параметры запуска. Флагов
//! для них нет. Сервер хранит настройки в своём `profiles.toml` и переводит их в
//! [`ProfileConfig`] и обратно; [`SettingsSpec`] говорит редактору в TUI, что у сервера есть.
//!
//! Одобрения требуют только права. Остальное доступ не расширяет: `api_request` и так
//! вызывает любую операцию в пределах уровня, а пользовательский инструмент не может
//! превысить уровень.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::access::ProfileAccess;

/// Имя «все наборы» в списке наборов.
pub const ALL_TOOLSETS: &str = "all";

/// Таймаут одного запроса к API по умолчанию, секунды.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Предел ответа агенту по умолчанию, байт.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Параметры запуска. `None` — значение сервера по умолчанию.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Таймаут одного запроса к API, секунды.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Предел ответа, который получает агент, байт.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<usize>,
    /// Уровень или фильтр логов (`info`, `x_core=debug`); без него — `RUST_LOG`, затем
    /// значение сервера по умолчанию.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
}

impl Limits {
    /// Таймаут запроса, секунды: из настроек или по умолчанию.
    pub fn timeout_secs(&self) -> u64 {
        self.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS)
    }

    /// Предел ответа, байт: из настроек или по умолчанию.
    pub fn response_bytes(&self) -> usize {
        self.max_response_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES)
    }

    /// Проверяет значения: ноль и пустой фильтр логов не имеют смысла. Сам фильтр
    /// проверяет сервер.
    pub fn validate(&self) -> Result<(), String> {
        if self.timeout == Some(0) {
            return Err("`timeout` must be greater than 0".into());
        }
        if self.max_response_bytes == Some(0) {
            return Err("`max_response_bytes` must be greater than 0".into());
        }
        // Пустой фильтр выключил бы и предупреждения.
        if self
            .log_level
            .as_ref()
            .is_some_and(|level| level.trim().is_empty())
        {
            return Err("`log_level` is empty".into());
        }
        Ok(())
    }
}

/// Настройки профиля.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileConfig {
    /// Права: на macOS действуют только одобренные.
    pub access: ProfileAccess,
    /// Включённые наборы инструментов; пусто — наборы по умолчанию (с
    /// `dynamic_toolsets` — ни одного при запуске).
    pub toolsets: Vec<String>,
    /// Агент включает наборы сам, по запросу.
    pub dynamic_toolsets: bool,
    /// Файлы пользовательских инструментов, кроме `tools.toml` рядом с `profiles.toml`.
    /// Абсолютные пути.
    pub tools_file: Vec<PathBuf>,
    /// Параметры запуска.
    pub limits: Limits,
}

impl ProfileConfig {
    /// Наборы для `call` и вкладки Tools, где включать наборы по запросу некому: если агент
    /// может включить любой набор, то все, иначе наборы профиля.
    pub fn console_toolsets(&self) -> Vec<String> {
        if self.dynamic_toolsets {
            vec![ALL_TOOLSETS.to_owned()]
        } else {
            self.toolsets.clone()
        }
    }

    /// Проверяет настройки, общие для всех серверов.
    pub fn validate(&self) -> Result<(), String> {
        self.limits.validate()?;
        match self.tools_file.iter().find(|path| !path.is_absolute()) {
            Some(path) => Err(format!(
                "the tools file {} must be an absolute path",
                path.display()
            )),
            None => Ok(()),
        }
    }
}

/// Набор инструментов для редактора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsetChoice {
    pub slug: String,
    pub description: String,
    /// Входит в наборы по умолчанию.
    pub default: bool,
}

/// Вид разрешения сервиса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    /// Переключатель.
    Switch,
    /// Текст (например адрес).
    Text,
}

/// Разрешение сервиса для редактора (см. [`ProfileAccess::grants`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSpec {
    /// Ключ в [`ProfileAccess::grants`]: `secret_values`.
    pub key: &'static str,
    /// Название в TUI: `Secret values`.
    pub label: &'static str,
    /// Что действует без разрешения: `off`, `https://api.example.com`.
    pub default: &'static str,
    pub kind: GrantKind,
}

/// Какие настройки есть у сервера.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsSpec {
    /// Все наборы сервера, в порядке показа.
    pub toolsets: Vec<ToolsetChoice>,
    /// Есть ли наборы по запросу.
    pub dynamic_toolsets: bool,
    pub grants: Vec<GrantSpec>,
}

impl SettingsSpec {
    /// Наборы, которые сервер включит с этими настройками при запуске.
    pub fn enabled_toolsets(&self, config: &ProfileConfig) -> Vec<&str> {
        let all = config.toolsets.iter().any(|slug| slug == ALL_TOOLSETS);
        self.toolsets
            .iter()
            .filter(|toolset| {
                if config.toolsets.is_empty() {
                    toolset.default && !config.dynamic_toolsets
                } else {
                    all || config.toolsets.contains(&toolset.slug)
                }
            })
            .map(|toolset| toolset.slug.as_str())
            .collect()
    }

    /// Включает или выключает набор. Выключить последний набор — вернуться к наборам по
    /// умолчанию.
    pub fn toggle_toolset(&self, config: &mut ProfileConfig, slug: &str) {
        let mut enabled: Vec<String> = self
            .enabled_toolsets(config)
            .into_iter()
            .map(str::to_owned)
            .collect();
        match enabled.iter().position(|known| known == slug) {
            Some(index) => {
                enabled.remove(index);
            }
            None => enabled.push(slug.to_owned()),
        }
        // Порядок — как у сервера, а не как нажимали клавиши.
        config.toolsets = self
            .toolsets
            .iter()
            .filter(|toolset| enabled.contains(&toolset.slug))
            .map(|toolset| toolset.slug.clone())
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SettingsSpec {
        let toolset = |slug: &str, default| ToolsetChoice {
            slug: slug.into(),
            description: String::new(),
            default,
        };
        SettingsSpec {
            toolsets: vec![toolset("a", true), toolset("b", false), toolset("c", true)],
            dynamic_toolsets: true,
            ..Default::default()
        }
    }

    #[test]
    fn enabled_toolsets_follow_the_settings() {
        let spec = spec();
        let mut config = ProfileConfig::default();
        assert_eq!(spec.enabled_toolsets(&config), ["a", "c"]);
        assert!(config.console_toolsets().is_empty());
        config.dynamic_toolsets = true;
        assert!(spec.enabled_toolsets(&config).is_empty());
        assert_eq!(config.console_toolsets(), [ALL_TOOLSETS]);
        config.toolsets = vec![ALL_TOOLSETS.into()];
        assert_eq!(spec.enabled_toolsets(&config), ["a", "b", "c"]);
    }

    #[test]
    fn toggling_starts_from_the_enabled_toolsets() {
        let spec = spec();
        let mut config = ProfileConfig::default();
        spec.toggle_toolset(&mut config, "b");
        assert_eq!(config.toolsets, ["a", "b", "c"]);
        spec.toggle_toolset(&mut config, "a");
        assert_eq!(config.toolsets, ["b", "c"]);
        assert_eq!(config.console_toolsets(), ["b", "c"]);

        config.toolsets = vec![ALL_TOOLSETS.into()];
        spec.toggle_toolset(&mut config, "c");
        assert_eq!(config.toolsets, ["a", "b"]);
        spec.toggle_toolset(&mut config, "a");
        spec.toggle_toolset(&mut config, "b");
        assert!(config.toolsets.is_empty());
    }

    #[test]
    fn invalid_values_are_refused() {
        let mut config = ProfileConfig::default();
        config.validate().unwrap();
        config.limits.timeout = Some(0);
        assert!(config.validate().unwrap_err().contains("timeout"));
        config.limits = Limits {
            max_response_bytes: Some(0),
            ..Default::default()
        };
        assert!(config.validate().is_err());
        config.limits = Limits {
            log_level: Some(" ".into()),
            ..Default::default()
        };
        assert!(config.validate().unwrap_err().contains("log_level"));
        config.limits = Limits::default();
        config.tools_file = vec!["tools.toml".into()];
        assert!(config.validate().unwrap_err().contains("absolute"));
    }
}
