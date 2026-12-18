//! Где сервер зарегистрирован в MCP-клиентах и с какими аргументами.
//!
//! Только чтение. Регистрацию пишет команда `connect` бинарника: для Claude Code — через
//! `claude mcp add`, для Codex — в `$CODEX_HOME/config.toml`. Здесь эти места читаются,
//! чтобы TUI показал, где подключён профиль и нет ли в регистрации удалённых флагов
//! ([`crate::removed`]): с ними сервер не даст клиенту своих инструментов.
//!
//! Конфигурации клиентов хранят и чужие секреты (токены других серверов, переменные
//! окружения). Наружу отсюда выходят только записи нашего бинарника, а из окружения —
//! только имена переменных, без значений.

use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value as JsonValue;

use crate::removed;

/// Как узнать записи своего бинарника.
#[derive(Debug, Clone, Copy)]
pub struct ServerIdentity<'a> {
    /// Имя исполняемого файла без расширения: `appstore-connect-mcp`.
    pub exe_stem: &'a str,
    /// Профиль, если в аргументах и окружении его нет: обычно `default`.
    pub default_profile: &'a str,
    /// Переменная окружения с профилем (`--profile` в `serve` читает её же).
    pub profile_env: &'a str,
}

/// MCP-клиент.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Client {
    ClaudeCode,
    Codex,
}

impl Client {
    /// Имя для людей.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
        }
    }
}

/// Где лежит запись.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Для всех проектов пользователя (`claude mcp add --scope user`, Codex).
    User,
    /// Для одного проекта, в `~/.claude.json` (`--scope local`).
    Local(PathBuf),
    /// В `.mcp.json` проекта (`--scope project`).
    Project(PathBuf),
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User => f.write_str("user"),
            Self::Local(path) => write!(f, "local: {}", path.display()),
            Self::Project(path) => write!(f, "project: {}", path.display()),
        }
    }
}

/// Аргументы `serve` из регистрации.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServeInvocation {
    /// Подкоманда (`serve`); `None`, если её нет.
    pub subcommand: Option<String>,
    /// Профиль: `--profile`, иначе переменная окружения, иначе профиль по умолчанию.
    pub profile: String,
    /// Удалённые флаги со значениями (`--allow-write`, `--toolsets apps`).
    pub removed: Vec<String>,
    /// Аргументы, которых у `serve` нет: с ними сервер не запустится.
    pub unknown: Vec<String>,
    /// HTTP-режим: сервер работает не через stdio.
    pub http: bool,
}

/// Одна регистрация сервера в клиенте.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub client: Client,
    pub scope: Scope,
    /// Имя сервера в клиенте (`appstore-connect`, `asc-work`).
    pub name: String,
    /// Команда запуска.
    pub command: PathBuf,
    /// Аргументы команды.
    pub args: Vec<String>,
    /// Имена переменных окружения записи (значения не читаются).
    pub env_names: Vec<String>,
    /// Запись включена (Codex: `enabled = false` выключает).
    pub enabled: bool,
    /// Разобранные аргументы `serve`.
    pub serve: ServeInvocation,
}

impl Registration {
    /// Запускает ли запись `serve` через stdio. Только такие записи сервер регистрирует
    /// сам, остальные меняет владелец.
    pub fn is_stdio_serve(&self) -> bool {
        self.serve.subcommand.as_deref() == Some("serve") && !self.serve.http
    }

    /// Аргументы для повторной регистрации: `serve --profile <имя>` и больше ничего.
    pub fn repaired_args(&self) -> Vec<String> {
        serve_args(&self.serve.profile)
    }
}

/// Аргументы, с которыми регистрируется профиль: настройки — в самом профиле.
pub fn serve_args(profile: &str) -> Vec<String> {
    ["serve", "--profile", profile].map(str::to_owned).into()
}

/// Что не так с регистрацией.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// В аргументах удалённые флаги: сервер запустится без инструментов сервиса и попросит
    /// исправить запись (см. [`crate::removed`]).
    RemovedFlags(Vec<String>),
    /// В аргументах то, чего у `serve` нет: сервер не запустится.
    UnknownArgs(Vec<String>),
    /// Не `serve` или не stdio: TUI не может судить об этой записи.
    NotServe,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemovedFlags(flags) => write!(
                f,
                "runs without its tools: removed options {}; register again (the settings are \
                 in the profile)",
                removed::describe(flags)
            ),
            Self::UnknownArgs(args) => write!(
                f,
                "will not start: unknown arguments {}; register again",
                removed::describe(args)
            ),
            Self::NotServe => f.write_str("not a stdio `serve` command"),
        }
    }
}

/// Проверяет регистрацию так же, как её проверит `serve` при запуске
/// ([`removed::parse`]).
pub fn check(registration: &Registration) -> Vec<Finding> {
    if !registration.is_stdio_serve() {
        return vec![Finding::NotServe];
    }
    let serve = &registration.serve;
    // Как в `removed::parse`: с удалённым флагом до разбора остальных аргументов не доходит.
    if !serve.removed.is_empty() {
        vec![Finding::RemovedFlags(serve.removed.clone())]
    } else if !serve.unknown.is_empty() {
        vec![Finding::UnknownArgs(serve.unknown.clone())]
    } else {
        Vec::new()
    }
}

/// Пути к конфигурациям клиентов.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigPaths {
    /// `~/.claude.json` (или `$CLAUDE_CONFIG_DIR/.claude.json`), а если есть старый
    /// `.config.json` — он.
    pub claude_json: Option<PathBuf>,
    /// `.mcp.json` текущего проекта.
    pub project_mcp_json: Option<PathBuf>,
    /// `$CODEX_HOME/config.toml` (или `~/.codex/config.toml`).
    pub codex_config: Option<PathBuf>,
}

impl ConfigPaths {
    /// Пути этого пользователя; `project` — каталог проекта для `.mcp.json`.
    pub fn discover(project: Option<&Path>) -> Self {
        let var = |name| std::env::var_os(name).map(PathBuf::from);
        Self::locate(
            dirs::home_dir(),
            var("CLAUDE_CONFIG_DIR"),
            var("CODEX_HOME"),
            project,
        )
    }

    /// Пустые переменные — всё равно что незаданные. Claude Code читает `.config.json` из
    /// каталога настроек (`$CLAUDE_CONFIG_DIR` или `~/.claude`), если он там есть (остался от
    /// старых версий), а иначе — `.claude.json`.
    fn locate(
        home: Option<PathBuf>,
        claude_dir: Option<PathBuf>,
        codex_home: Option<PathBuf>,
        project: Option<&Path>,
    ) -> Self {
        let set = |dir: Option<PathBuf>| dir.filter(|dir| !dir.as_os_str().is_empty());
        let in_home = |name| home.as_ref().map(|home| home.join(name));
        let claude_dir = set(claude_dir);
        let legacy = claude_dir
            .clone()
            .or_else(|| in_home(".claude"))
            .map(|dir| dir.join(".config.json"))
            .filter(|path| path.exists());
        let codex_home = set(codex_home).or_else(|| in_home(".codex"));
        Self {
            claude_json: legacy
                .or_else(|| claude_dir.map(|dir| dir.join(".claude.json")))
                .or_else(|| in_home(".claude.json")),
            project_mcp_json: project.map(|dir| dir.join(".mcp.json")),
            codex_config: codex_home.map(|dir| dir.join("config.toml")),
        }
    }
}

/// Результат поиска: регистрации и то, что прочитать не удалось.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub registrations: Vec<Registration>,
    /// Файлы, которые есть, но не разобрались (путь и причина).
    pub problems: Vec<String>,
}

/// Находит регистрации бинарника во всех известных местах. Отсутствующий файл — не
/// ошибка; испорченный попадает в [`Found::problems`].
pub fn find(paths: &ConfigPaths, id: &ServerIdentity<'_>) -> Found {
    let mut found = Found::default();
    if let Some(path) = &paths.claude_json {
        read_into(&mut found, path, |text| claude_json(text, id));
    }
    if let Some(path) = &paths.project_mcp_json {
        let project = path.parent().unwrap_or(Path::new("")).to_path_buf();
        read_into(&mut found, path, |text| {
            project_mcp_json(text, &project, id)
        });
    }
    if let Some(path) = &paths.codex_config {
        read_into(&mut found, path, |text| codex_toml(text, id));
    }
    found
}

fn read_into(
    found: &mut Found,
    path: &Path,
    parse: impl FnOnce(&str) -> Result<Vec<Registration>, String>,
) {
    match std::fs::read_to_string(path) {
        Ok(text) => match parse(&text) {
            Ok(registrations) => found.registrations.extend(registrations),
            Err(reason) => found.problems.push(format!("{}: {reason}", path.display())),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => found.problems.push(format!("{}: {err}", path.display())),
    }
}

/// `~/.claude.json`: `mcpServers` пользователя и `projects.<путь>.mcpServers`.
pub fn claude_json(text: &str, id: &ServerIdentity<'_>) -> Result<Vec<Registration>, String> {
    let root: JsonValue = serde_json::from_str(text).map_err(|err| err.to_string())?;
    let mut out = claude_servers(root.get("mcpServers"), Scope::User, id);
    if let Some(JsonValue::Object(projects)) = root.get("projects") {
        for (path, project) in projects {
            out.extend(claude_servers(
                project.get("mcpServers"),
                Scope::Local(PathBuf::from(path)),
                id,
            ));
        }
    }
    Ok(out)
}

/// `.mcp.json` проекта: `mcpServers`.
pub fn project_mcp_json(
    text: &str,
    project: &Path,
    id: &ServerIdentity<'_>,
) -> Result<Vec<Registration>, String> {
    let root: JsonValue = serde_json::from_str(text).map_err(|err| err.to_string())?;
    Ok(claude_servers(
        root.get("mcpServers"),
        Scope::Project(project.to_path_buf()),
        id,
    ))
}

fn claude_servers(
    servers: Option<&JsonValue>,
    scope: Scope,
    id: &ServerIdentity<'_>,
) -> Vec<Registration> {
    let Some(JsonValue::Object(servers)) = servers else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, server) in servers {
        let Some(command) = server.get("command").and_then(JsonValue::as_str) else {
            continue;
        };
        let args: Vec<String> = server
            .get("args")
            .and_then(JsonValue::as_array)
            .map(|args| {
                args.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let env = json_env(server.get("env"));
        if let Some(registration) = registration(
            Client::ClaudeCode,
            scope.clone(),
            name,
            command,
            args,
            env,
            true,
            id,
        ) {
            out.push(registration);
        }
    }
    out
}

/// Пары окружения записи: имя и значение. Значение нужно только для переменной профиля;
/// остальные значения дальше [`registration`] не уходят.
fn json_env(env: Option<&JsonValue>) -> Vec<(String, Option<String>)> {
    match env {
        Some(JsonValue::Object(env)) => env
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().map(str::to_owned)))
            .collect(),
        _ => Vec::new(),
    }
}

/// `$CODEX_HOME/config.toml`: `[mcp_servers.<имя>]`.
pub fn codex_toml(text: &str, id: &ServerIdentity<'_>) -> Result<Vec<Registration>, String> {
    let root: toml::Table = text
        .parse()
        .map_err(|err: toml::de::Error| err.to_string())?;
    let Some(toml::Value::Table(servers)) = root.get("mcp_servers") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (name, server) in servers {
        let Some(command) = server.get("command").and_then(toml::Value::as_str) else {
            continue;
        };
        let args: Vec<String> = server
            .get("args")
            .and_then(toml::Value::as_array)
            .map(|args| {
                args.iter()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let env = match server.get("env") {
            Some(toml::Value::Table(env)) => env
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().map(str::to_owned)))
                .collect(),
            _ => Vec::new(),
        };
        let enabled = server
            .get("enabled")
            .and_then(toml::Value::as_bool)
            .unwrap_or(true);
        if let Some(registration) = registration(
            Client::Codex,
            Scope::User,
            name,
            command,
            args,
            env,
            enabled,
            id,
        ) {
            out.push(registration);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn registration(
    client: Client,
    scope: Scope,
    name: &str,
    command: &str,
    args: Vec<String>,
    env: Vec<(String, Option<String>)>,
    enabled: bool,
    id: &ServerIdentity<'_>,
) -> Option<Registration> {
    let command = PathBuf::from(command);
    if !is_our_exe(&command, id.exe_stem) {
        return None;
    }
    let env_profile = env
        .iter()
        .find(|(key, _)| key == id.profile_env)
        .and_then(|(_, value)| value.clone());
    let serve = parse_serve(&args, env_profile.as_deref(), id.default_profile);
    Some(Registration {
        client,
        scope,
        name: name.to_owned(),
        command,
        args,
        env_names: env.into_iter().map(|(key, _)| key).collect(),
        enabled,
        serve,
    })
}

fn is_our_exe(command: &Path, stem: &str) -> bool {
    // Имя файла берём по обоим разделителям: запись с путём Windows (`C:\tools\x.exe`)
    // может попасться и на другой системе. Без учёта регистра и расширения `.exe`.
    let text = command.to_string_lossy();
    let file = text.rsplit(['/', '\\']).next().unwrap_or(&text);
    let name = match file.len().checked_sub(4) {
        Some(cut) if file.is_char_boundary(cut) && file[cut..].eq_ignore_ascii_case(".exe") => {
            &file[..cut]
        }
        _ => file,
    };
    name.eq_ignore_ascii_case(stem)
}

/// Разбирает аргументы записи. Удалённые флаги ищет [`removed::split`], как и `serve` при
/// запуске; из остальных у `serve` через stdio есть только `--profile`.
pub fn parse_serve(
    args: &[String],
    env_profile: Option<&str>,
    default_profile: &str,
) -> ServeInvocation {
    let split = removed::split(args);
    let mut out = ServeInvocation {
        removed: split.removed,
        http: split.http,
        ..Default::default()
    };
    let mut profile = None;
    let mut iter = split.kept.iter();
    while let Some(arg) = iter.next() {
        if arg == "--profile" {
            profile = iter.next().cloned();
        } else if let Some(value) = arg.strip_prefix("--profile=") {
            profile = Some(value.to_owned());
        } else if !arg.starts_with('-') && out.subcommand.is_none() {
            out.subcommand = Some(arg.clone());
        } else {
            out.unknown.push(arg.clone());
        }
    }
    out.profile = profile
        .or_else(|| env_profile.map(str::to_owned))
        .unwrap_or_else(|| default_profile.to_owned());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: ServerIdentity<'static> = ServerIdentity {
        exe_stem: "x-mcp",
        default_profile: "default",
        profile_env: "X_MCP_PROFILE",
    };

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_serve_arguments() {
        let serve = parse_serve(
            &strings(&[
                "serve",
                "--profile=work",
                "--allow-destructive",
                "--allow-path",
                "/data",
                "--toolsets",
                "apps,builds",
                "--dynamic-toolsets",
                "--timeout",
                "30",
            ]),
            None,
            "default",
        );
        assert_eq!(serve.subcommand.as_deref(), Some("serve"));
        assert_eq!(serve.profile, "work");
        assert_eq!(
            serve.removed,
            [
                "--allow-destructive",
                "--allow-path /data",
                "--toolsets apps,builds",
                "--dynamic-toolsets",
                "--timeout 30"
            ]
        );
        assert!(!serve.http);
    }

    #[test]
    fn profile_comes_from_env_then_default() {
        assert_eq!(
            parse_serve(&strings(&["serve"]), Some("ci"), "default").profile,
            "ci"
        );
        assert_eq!(
            parse_serve(&strings(&["serve"]), None, "default").profile,
            "default"
        );
        assert_eq!(
            parse_serve(
                &strings(&["serve", "--profile", "p"]),
                Some("ci"),
                "default"
            )
            .profile,
            "p"
        );
    }

    #[test]
    fn claude_json_finds_user_and_local_entries_of_our_exe_only() {
        let text = r#"{
            "mcpServers": {
                "x": {"type": "stdio", "command": "/opt/homebrew/bin/x-mcp",
                      "args": ["serve", "--allow-write"],
                      "env": {"X_MCP_PROFILE": "work", "SECRET_TOKEN": "s3cr3t"}},
                "other": {"command": "/bin/other-mcp", "args": ["serve"]},
                "remote": {"type": "http", "url": "https://example.com/mcp"}
            },
            "projects": {
                "/p/one": {"mcpServers": {"x-local": {"command": "x-mcp", "args": ["serve"]}}},
                "/p/two": {}
            }
        }"#;
        let found = claude_json(text, &ID).unwrap();
        assert_eq!(found.len(), 2);
        let user = &found[0];
        assert_eq!(user.scope, Scope::User);
        assert_eq!(user.serve.profile, "work");
        assert_eq!(user.env_names, ["SECRET_TOKEN", "X_MCP_PROFILE"]);
        // Значения окружения не сохраняются нигде в записи.
        assert!(!format!("{user:?}").contains("s3cr3t"));
        assert_eq!(found[1].scope, Scope::Local(PathBuf::from("/p/one")));
    }

    #[test]
    fn codex_toml_reads_enabled_and_args() {
        let text = r#"
            [mcp_servers.x]
            command = 'C:\tools\X-MCP.exe'
            args = ["serve", "--profile", "win"]
            enabled = false

            [mcp_servers.web]
            url = "https://example.com/mcp"
            bearer_token = "tok"
        "#;
        let found = codex_toml(text, &ID).unwrap();
        assert_eq!(found.len(), 1);
        assert!(!found[0].enabled);
        assert_eq!(found[0].serve.profile, "win");
        assert_eq!(found[0].client, Client::Codex);
    }

    #[test]
    fn broken_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let broken = dir.path().join(".claude.json");
        std::fs::write(&broken, "{not json").unwrap();
        let paths = ConfigPaths {
            claude_json: Some(broken),
            project_mcp_json: Some(dir.path().join("missing.json")),
            codex_config: None,
        };
        let found = find(&paths, &ID);
        assert!(found.registrations.is_empty());
        assert_eq!(found.problems.len(), 1);
    }

    #[test]
    fn project_mcp_json_is_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".mcp.json"),
            r#"{"mcpServers": {"x": {"command": "x-mcp", "args": ["serve"]}}}"#,
        )
        .unwrap();
        let found = find(&ConfigPaths::discover(Some(dir.path())), &ID);
        assert!(
            found
                .registrations
                .iter()
                .any(|r| r.scope == Scope::Project(dir.path().to_path_buf()))
        );
    }

    fn reg(args: &[&str]) -> Registration {
        registration(
            Client::ClaudeCode,
            Scope::User,
            "x",
            "x-mcp",
            strings(args),
            Vec::new(),
            true,
            &ID,
        )
        .unwrap()
    }

    #[derive(Debug, clap::Parser)]
    enum Cli {
        Serve {
            #[arg(long)]
            profile: Option<String>,
        },
    }

    /// Что сделает `serve` с аргументами записи, когда его запустит клиент.
    fn starts_with_tools(registration: &Registration) -> bool {
        let args: Vec<std::ffi::OsString> = std::iter::once("x-mcp".to_owned())
            .chain(registration.args.iter().cloned())
            .map(Into::into)
            .collect();
        matches!(
            removed::parse_from::<Cli>("x-mcp", &args, false),
            Ok(removed::Parsed::Cli(_))
        )
    }

    #[test]
    fn findings_match_what_serve_does() {
        for args in [
            &["serve"][..],
            &["serve", "--profile", "work"],
            &["serve", "--profile", "work", "--timeout", "30"],
            &["serve", "--profile", "work", "--unknown"],
            &["serve", "extra"],
            &["serve", "--allow-write", "--unknown"],
            &["serve", "--allow-write"],
            &["serve", "--allow-path=/data", "--profile=work"],
            &["serve", "--toolsets", "a,b", "--dynamic-toolsets"],
            &["serve", "--tools-file", "/t.toml"],
        ] {
            let registration = reg(args);
            let findings = check(&registration);
            assert_eq!(
                findings.is_empty(),
                starts_with_tools(&registration),
                "{args:?}"
            );
            // Исправленная запись запускается с инструментами, профиль тот же.
            let repaired = registration.repaired_args();
            let repaired = reg(&repaired.iter().map(String::as_str).collect::<Vec<_>>());
            assert!(check(&repaired).is_empty(), "{args:?}");
            assert!(starts_with_tools(&repaired), "{args:?}");
            assert_eq!(repaired.serve.profile, registration.serve.profile);
        }
        let findings = check(&reg(&["serve", "--toolsets", "a,b"]));
        assert!(findings[0].to_string().contains("`--toolsets a,b`"));
        let findings = check(&reg(&["serve", "--unknown"]));
        assert!(findings[0].to_string().contains("will not start"));
        for args in [
            &["auth", "status"][..],
            &["serve", "--http", "--allow-write"],
            &["serve", "--http-config", "/etc/x.toml"],
        ] {
            assert_eq!(check(&reg(args)), vec![Finding::NotServe]);
        }
    }

    #[test]
    fn config_paths_are_those_the_clients_read() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let custom = dir.path().join("custom");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&custom).unwrap();
        let locate = |claude: Option<&Path>, codex: Option<&Path>| {
            ConfigPaths::locate(
                Some(home.clone()),
                claude.map(Path::to_path_buf),
                codex.map(Path::to_path_buf),
                None,
            )
        };
        let empty = Some(Path::new(""));
        for unset in [None, empty] {
            let paths = locate(unset, unset);
            assert_eq!(paths.claude_json, Some(home.join(".claude.json")));
            assert_eq!(paths.codex_config, Some(home.join(".codex/config.toml")));
        }
        let paths = locate(Some(&custom), Some(&custom));
        assert_eq!(paths.claude_json, Some(custom.join(".claude.json")));
        assert_eq!(paths.codex_config, Some(custom.join("config.toml")));

        // Старый файл заменяет `.claude.json` только в своём каталоге настроек.
        let legacy = home.join(".claude/.config.json");
        std::fs::write(&legacy, "{}").unwrap();
        for unset in [None, empty] {
            assert_eq!(locate(unset, None).claude_json, Some(legacy.clone()));
        }
        let paths = locate(Some(&custom), None);
        assert_eq!(paths.claude_json, Some(custom.join(".claude.json")));
        std::fs::write(custom.join(".config.json"), "{}").unwrap();
        let paths = locate(Some(&custom), None);
        assert_eq!(paths.claude_json, Some(custom.join(".config.json")));
    }

    #[test]
    fn repaired_args_only_name_the_profile() {
        assert_eq!(
            reg(&["serve", "--allow-write", "--timeout", "30"]).repaired_args(),
            ["serve", "--profile", "default"]
        );
        assert_eq!(
            reg(&["serve", "--profile=work", "--toolsets", "a"]).repaired_args(),
            ["serve", "--profile", "work"]
        );
    }
}
