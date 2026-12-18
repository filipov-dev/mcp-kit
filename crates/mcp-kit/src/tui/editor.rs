//! Редактор настроек профиля: строки вкладки Settings и их изменение. Без терминала:
//! проверяется тестами.

use std::path::PathBuf;

use crate::access::{AccessLevel, GRANT_ON};
use crate::settings::{
    ALL_TOOLSETS, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT_SECS, GrantKind, ProfileConfig,
    SettingsSpec,
};

/// Строка редактора. Номера — индексы в [`ProfileConfig`] и [`SettingsSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Level,
    Path(usize),
    AddPath,
    Grant(usize),
    Dynamic,
    Toolset(usize),
    ToolsFile(usize),
    AddToolsFile,
    Timeout,
    MaxResponseBytes,
    LogLevel,
}

/// Строки редактора по порядку.
pub fn rows(spec: &SettingsSpec, config: &ProfileConfig) -> Vec<Row> {
    let mut rows = vec![Row::Level];
    rows.extend((0..config.access.allow_path.len()).map(Row::Path));
    rows.push(Row::AddPath);
    rows.extend((0..spec.grants.len()).map(Row::Grant));
    rows.extend([Row::Timeout, Row::MaxResponseBytes, Row::LogLevel]);
    rows.extend((0..config.tools_file.len()).map(Row::ToolsFile));
    rows.push(Row::AddToolsFile);
    if spec.dynamic_toolsets {
        rows.push(Row::Dynamic);
    }
    rows.extend((0..spec.toolsets.len()).map(Row::Toolset));
    rows
}

/// Что делает Enter или пробел на строке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Activated {
    /// Настройка изменена.
    Changed,
    /// Нужен ввод: начальный текст.
    Edit(String),
    /// На строке нечего менять.
    Nothing,
}

/// Меняет настройку строки или просит ввести значение.
pub fn activate(spec: &SettingsSpec, config: &mut ProfileConfig, row: Row) -> Activated {
    match row {
        Row::Level => {
            let level = config.access.level;
            config.access.level = match level {
                AccessLevel::Read => AccessLevel::Write,
                AccessLevel::Write => AccessLevel::Destructive,
                AccessLevel::Destructive => AccessLevel::Read,
            };
        }
        Row::Grant(index) => {
            let Some(grant) = spec.grants.get(index) else {
                return Activated::Nothing;
            };
            match grant.kind {
                GrantKind::Switch => {
                    let on = !config.access.switch(grant.key);
                    config.access.set_grant(grant.key, on.then_some(GRANT_ON));
                }
                GrantKind::Text => {
                    return Activated::Edit(
                        config.access.text(grant.key).unwrap_or_default().to_owned(),
                    );
                }
            }
        }
        Row::Dynamic => config.dynamic_toolsets = !config.dynamic_toolsets,
        Row::Toolset(index) => match spec.toolsets.get(index) {
            Some(toolset) => spec.toggle_toolset(config, &toolset.slug),
            None => return Activated::Nothing,
        },
        Row::AddPath | Row::AddToolsFile => return Activated::Edit(String::new()),
        Row::Timeout => return Activated::Edit(text(config.limits.timeout)),
        Row::MaxResponseBytes => return Activated::Edit(text(config.limits.max_response_bytes)),
        Row::LogLevel => {
            return Activated::Edit(config.limits.log_level.clone().unwrap_or_default());
        }
        Row::Path(_) | Row::ToolsFile(_) => return Activated::Nothing,
    }
    Activated::Changed
}

fn text<T: ToString>(value: Option<T>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

/// Записывает введённое значение. Пустое — значение по умолчанию.
pub fn submit(
    spec: &SettingsSpec,
    config: &mut ProfileConfig,
    row: Row,
    value: &str,
) -> Result<(), String> {
    let value = value.trim();
    match row {
        Row::AddPath => add_path(&mut config.access.allow_path, value)?,
        Row::AddToolsFile => add_path(&mut config.tools_file, value)?,
        Row::Grant(index) => {
            if let Some(grant) = spec.grants.get(index) {
                config.access.set_grant(grant.key, Some(value));
            }
        }
        Row::Timeout => config.limits.timeout = number(value)?,
        Row::MaxResponseBytes => config.limits.max_response_bytes = number(value)?,
        Row::LogLevel => {
            config.limits.log_level = (!value.is_empty()).then(|| value.to_owned());
        }
        Row::Level | Row::Dynamic | Row::Toolset(_) | Row::Path(_) | Row::ToolsFile(_) => {}
    }
    config.limits.validate()
}

fn add_path(paths: &mut Vec<PathBuf>, value: &str) -> Result<(), String> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!("`{value}` is not an absolute path"));
    }
    if !paths.contains(&path) {
        paths.push(path);
    }
    Ok(())
}

fn number<T: std::str::FromStr>(value: &str) -> Result<Option<T>, String> {
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse()
        .map(Some)
        .map_err(|_| format!("`{value}` is not a whole number"))
}

/// Удаляет значение строки или возвращает значение по умолчанию. `false` — нечего.
pub fn clear(spec: &SettingsSpec, config: &mut ProfileConfig, row: Row) -> bool {
    match row {
        Row::Path(index) if index < config.access.allow_path.len() => {
            config.access.allow_path.remove(index);
        }
        Row::ToolsFile(index) if index < config.tools_file.len() => {
            config.tools_file.remove(index);
        }
        Row::Grant(index) => match spec.grants.get(index) {
            Some(grant) => config.access.set_grant(grant.key, None),
            None => return false,
        },
        Row::Timeout => config.limits.timeout = None,
        Row::MaxResponseBytes => config.limits.max_response_bytes = None,
        Row::LogLevel => config.limits.log_level = None,
        Row::Level
        | Row::Dynamic
        | Row::AddPath
        | Row::AddToolsFile
        | Row::Toolset(_)
        | Row::Path(_)
        | Row::ToolsFile(_) => return false,
    }
    true
}

/// Название и значение строки. Уровень и наборы рисует [`super::view`].
pub fn describe(spec: &SettingsSpec, config: &ProfileConfig, row: Row) -> (String, String) {
    let default = |value: String| format!("{value} (default)");
    let (label, value) = match row {
        Row::Level => ("Level", config.access.level.to_string()),
        Row::Path(index) => (
            "Directory",
            config
                .access
                .allow_path
                .get(index)
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
        ),
        Row::AddPath => ("Directory", "+ add".to_owned()),
        Row::Grant(index) => match spec.grants.get(index) {
            Some(grant) => (
                grant.label,
                match config.access.text(grant.key) {
                    Some(value) => value.to_owned(),
                    None => default(grant.default.to_owned()),
                },
            ),
            None => ("", String::new()),
        },
        Row::Dynamic => (
            "Toolsets on demand",
            if config.dynamic_toolsets { "on" } else { "off" }.to_owned(),
        ),
        Row::Toolset(index) => (
            "Toolset",
            spec.toolsets
                .get(index)
                .map(|toolset| toolset.slug.clone())
                .unwrap_or_default(),
        ),
        Row::ToolsFile(index) => (
            "Tools file",
            config
                .tools_file
                .get(index)
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
        ),
        Row::AddToolsFile => ("Tools file", "+ add".to_owned()),
        Row::Timeout => (
            "API timeout, s",
            config
                .limits
                .timeout
                .map(|value| value.to_string())
                .unwrap_or_else(|| default(DEFAULT_TIMEOUT_SECS.to_string())),
        ),
        Row::MaxResponseBytes => (
            "Max response, bytes",
            config
                .limits
                .max_response_bytes
                .map(|value| value.to_string())
                .unwrap_or_else(|| default(DEFAULT_MAX_RESPONSE_BYTES.to_string())),
        ),
        Row::LogLevel => (
            "Log level",
            config
                .limits
                .log_level
                .clone()
                .unwrap_or_else(|| "default".to_owned()),
        ),
    };
    (label.to_owned(), value)
}

/// Все наборы.
pub fn all_toolsets(config: &mut ProfileConfig) {
    config.toolsets = vec![ALL_TOOLSETS.to_owned()];
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::settings::{GrantSpec, ToolsetChoice};

    pub fn spec() -> SettingsSpec {
        let toolset = |slug: &str, default| ToolsetChoice {
            slug: slug.into(),
            description: format!("{slug} tools"),
            default,
        };
        SettingsSpec {
            toolsets: vec![toolset("apps", true), toolset("builds", false)],
            dynamic_toolsets: true,
            grants: vec![
                GrantSpec {
                    key: "secret_values",
                    label: "Secret values",
                    default: "off",
                    kind: GrantKind::Switch,
                },
                GrantSpec {
                    key: "base_url",
                    label: "API address",
                    default: "https://api.example.com",
                    kind: GrantKind::Text,
                },
            ],
        }
    }

    #[test]
    fn every_setting_has_a_row_that_changes_it() {
        let spec = spec();
        let mut config = ProfileConfig::default();
        let path = if cfg!(windows) { r"C:\data" } else { "/data" };
        for row in rows(&spec, &config) {
            let before = config.clone();
            if let Activated::Edit(text) = activate(&spec, &mut config, row) {
                assert_eq!(text, "");
                let value = match row {
                    Row::Timeout | Row::MaxResponseBytes => "5",
                    Row::AddPath | Row::AddToolsFile => path,
                    _ => "debug",
                };
                submit(&spec, &mut config, row, value).unwrap();
            }
            assert_ne!(config, before, "{row:?}");
            assert!(!describe(&spec, &config, row).0.is_empty(), "{row:?}");
        }
        assert_eq!(config.access.level, AccessLevel::Write);
        assert!(config.access.switch("secret_values"));
        assert_eq!(config.access.text("base_url"), Some("debug"));
        assert_eq!(config.tools_file, [PathBuf::from(path)]);
        assert_eq!(config.limits.timeout, Some(5));

        // Всё, кроме уровня и наборов, можно вернуть к значению по умолчанию.
        while let Some(row) = rows(&spec, &config).into_iter().find(|row| {
            let mut changed = config.clone();
            clear(&spec, &mut changed, *row) && changed != config
        }) {
            assert!(clear(&spec, &mut config, row));
        }
        assert!(config.access.allow_path.is_empty());
        assert!(config.access.grants.is_empty());
        assert!(config.tools_file.is_empty());
        assert_eq!(config.limits, Default::default());
    }

    #[test]
    fn invalid_values_are_refused() {
        let spec = spec();
        let mut config = ProfileConfig::default();
        for (row, value) in [
            (Row::AddPath, "relative"),
            (Row::AddToolsFile, "relative"),
            (Row::Timeout, "soon"),
            (Row::Timeout, "0"),
            (Row::MaxResponseBytes, "-1"),
        ] {
            assert!(
                submit(&spec, &mut config.clone(), row, value).is_err(),
                "{row:?} {value}"
            );
        }
        submit(&spec, &mut config, Row::Timeout, "").unwrap();
        assert_eq!(config, ProfileConfig::default());
    }
}
