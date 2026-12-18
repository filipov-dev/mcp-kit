//! Удалённые флаги: понятная подсказка вместо отказа разбора аргументов.
//!
//! Сервер настраивается только в `<бинарник> ui` (настройки профиля), а в HTTP-режиме —
//! файлом `--http-config` ([`crate::http`]). У `serve` остались `--profile` и
//! `--http-config`. Раньше настройки задавали флаги, и они остались в регистрациях
//! MCP-клиентов, сделанных прежними версиями. Не учитывать такой флаг нельзя: он мог
//! сужать права. Поэтому:
//!
//! - `serve` через stdio, который запустил клиент, не выходит (клиент показал бы только
//!   «сервер не запустился»), а работает как [`NoticeServer`]: без инструментов сервиса,
//!   профиля и ключа. Инструкции и единственный инструмент говорят, что запустить
//!   `<бинарник> ui`; то же пишется в stderr;
//! - в терминале, при прежнем запуске HTTP и в остальных командах — ошибка с подсказкой и
//!   код 2.
//!
//! `serve` и `ui` ищут такие флаги одной функцией [`split`], поэтому вкладка Clients
//! говорит о регистрации то же, что произойдёт при запуске.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::Arc;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler, ServiceExt};
use serde_json::json;

/// Код выхода при ошибке в аргументах (как у clap).
const USAGE_EXIT_CODE: u8 = 2;

/// Инструмент [`NoticeServer`].
pub const NOTICE_TOOL: &str = "setup_required";

/// Удалённые флаги настроек: имя и есть ли у флага значение. Были у `serve`, `call`,
/// `connect` и других команд.
const SETTINGS: [(&str, bool); 14] = [
    ("--allow-write", false),
    ("--allow-destructive", false),
    ("--allow-path", true),
    ("--toolsets", true),
    ("--dynamic-toolsets", false),
    ("--no-dynamic-toolsets", false),
    ("--tools-file", true),
    ("--timeout", true),
    ("--max-response-bytes", true),
    ("--log-level", true),
    (STATUS, false),
    ("--allow-secret-values", false),
    ("--allow-keychain-source", false),
    ("--base-url", true),
];

/// Удалённые флаги HTTP-режима `serve`. У других команд флаги с такими именами есть
/// (`connect --key-file`), поэтому вне `serve` они не удалённые.
const HTTP: [(&str, bool); 14] = [
    ("--http", false),
    ("--listen", true),
    ("--access-tokens", true),
    ("--allowed-host", true),
    ("--allowed-origin", true),
    ("--max-request-bytes", true),
    ("--key-file", true),
    ("--key-id", true),
    ("--push-file", true),
    ("--secret-file", true),
    ("--client-id", true),
    ("--region", true),
    ("--org-id", true),
    ("--cloud-org-id", true),
];

/// Печатал настройки и выходил: с клиентом такую команду не запускают.
const STATUS: &str = "--status";

/// Файл HTTP-режима: единственный параметр `serve`, кроме профиля.
pub const HTTP_CONFIG: &str = "--http-config";

fn lookup<'a>(flags: &'a [(&'static str, bool)], arg: &str) -> Option<&'a (&'static str, bool)> {
    let name = arg.split_once('=').map_or(arg, |(name, _)| name);
    flags.iter().find(|(flag, _)| *flag == name)
}

/// Аргументы `serve`, разделённые на оставшиеся и удалённые.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitArgs {
    /// Аргументы без удалённых флагов и их значений.
    pub kept: Vec<String>,
    /// Удалённые флаги вместе со значением: `--allow-write`, `--toolsets apps,builds`.
    pub removed: Vec<String>,
    /// Запуск HTTP-режима: прежними флагами или с [`HTTP_CONFIG`].
    pub http: bool,
}

/// Делит аргументы `serve` на оставшиеся и удалённые.
pub fn split(args: &[String]) -> SplitArgs {
    let mut out = SplitArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let http = lookup(&HTTP, arg);
        out.http |= http.is_some() || lookup(&[(HTTP_CONFIG, true)], arg).is_some();
        match http.or_else(|| lookup(&SETTINGS, arg)) {
            None => out.kept.push(arg.clone()),
            Some((_, true)) if !arg.contains('=') => {
                out.removed.push(match iter.next() {
                    Some(value) => format!("{arg} {value}"),
                    None => arg.clone(),
                });
            }
            Some(_) => out.removed.push(arg.clone()),
        }
    }
    out
}

/// Что делать с аргументами командной строки.
#[derive(Debug)]
pub enum Parsed<C> {
    /// Аргументы разобраны.
    Cli(C),
    /// В аргументах удалённый флаг: вызвать [`Removed::report`] и вернуть её код выхода.
    Removed(Removed),
}

/// Разбирает аргументы командной строки вместо `clap::Parser::parse`. Обычные ошибки,
/// `--help` и `--version` — как в clap (завершают процесс). `bin` — имя бинарника.
pub fn parse<C: clap::Parser>(bin: &str) -> Parsed<C> {
    let args: Vec<OsString> = std::env::args_os().collect();
    parse_from(bin, &args, std::io::stdin().is_terminal()).unwrap_or_else(|err| err.exit())
}

/// [`parse`] с явными аргументами (первый — имя программы). `terminal` — stdin подключён к
/// терминалу, то есть команду запустил человек, а не MCP-клиент.
pub fn parse_from<C: clap::Parser>(
    bin: &str,
    args: &[OsString],
    terminal: bool,
) -> Result<Parsed<C>, clap::Error> {
    let removed = |place, flags| {
        let version = C::command().get_version().unwrap_or_default().to_owned();
        Ok(Parsed::Removed(Removed {
            bin: bin.to_owned(),
            version,
            flags,
            place,
        }))
    };
    // `serve` не принимает произвольных аргументов, поэтому его строка разбирается целиком,
    // той же функцией, что и регистрации в `ui`.
    if args.get(1).is_some_and(|arg| arg == "serve") {
        let rest: Vec<String> = args[2..]
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let has = |names: &[&str]| rest.iter().any(|arg| names.contains(&arg.as_str()));
        let split = split(&rest);
        if !split.removed.is_empty() && !has(&["--help", "-h"]) {
            let place = if split.http && has_http_mode(&C::command()) {
                Place::Http
            } else if terminal || split.http || has(&[STATUS]) {
                Place::Console
            } else {
                Place::Client
            };
            return removed(place, split.removed);
        }
    }
    // В остальных командах (у `call` свои аргументы инструмента) удалённый флаг — тот, на
    // котором остановился clap.
    match C::try_parse_from(args) {
        Ok(cli) => Ok(Parsed::Cli(cli)),
        Err(err) => match unknown_flag(&err) {
            Some(flag) => removed(Place::Console, vec![flag.to_owned()]),
            None => Err(err),
        },
    }
}

/// Есть ли у сервера HTTP-режим, то есть `serve --http-config`.
fn has_http_mode(command: &clap::Command) -> bool {
    command.find_subcommand("serve").is_some_and(|serve| {
        serve
            .get_arguments()
            .any(|arg| arg.get_long() == HTTP_CONFIG.strip_prefix("--"))
    })
}

/// Удалённый флаг, который clap не узнал.
fn unknown_flag(err: &clap::Error) -> Option<&'static str> {
    if err.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    match err.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(arg)) => lookup(&SETTINGS, arg).map(|(name, _)| *name),
        _ => None,
    }
}

/// Где встретился удалённый флаг.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `serve` через stdio, запущенный MCP-клиентом.
    Client,
    /// `serve` в HTTP-режиме.
    Http,
    /// Команда в терминале или не `serve`.
    Console,
}

/// Удалённые флаги в аргументах запуска.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    bin: String,
    version: String,
    flags: Vec<String>,
    place: Place,
}

impl Removed {
    pub fn place(&self) -> Place {
        self.place
    }

    /// Что не так и что сделать.
    pub fn message(&self) -> String {
        let bin = &self.bin;
        let what = describe(&self.flags);
        match self.place {
            Place::Client => format!(
                "this registration of {bin} uses removed options: {what}. The server is \
                 configured only in `{bin} ui` now: run it in a terminal, repair this \
                 registration and check the settings of the profile there, then restart the \
                 MCP client. Until then the server runs without its tools"
            ),
            Place::Http => format!(
                "removed options: {what}. In HTTP mode all the settings are in one file: \
                 `{bin} serve {HTTP_CONFIG} <file>` (see `{bin} serve --help`)"
            ),
            Place::Console => {
                format!("removed options: {what}. The server is configured only in `{bin} ui` now")
            }
        }
    }

    /// Сообщает об удалённых флагах в stderr. Запущенный клиентом `serve` после этого
    /// отвечает клиенту как [`NoticeServer`], пока тот не отключится. Возвращает код
    /// выхода.
    pub async fn report(self) -> ExitCode {
        let message = self.message();
        eprintln!("{}: {message}", self.bin);
        if self.place == Place::Client {
            match self.server().serve(rmcp::transport::stdio()).await {
                Ok(running) => {
                    if let Err(err) = running.waiting().await {
                        eprintln!("{}: {err}", self.bin);
                    }
                }
                Err(err) => eprintln!("{}: {err}", self.bin),
            }
        }
        ExitCode::from(USAGE_EXIT_CODE)
    }

    /// Сервер, который сообщает об удалённых флагах.
    pub fn server(&self) -> NoticeServer {
        NoticeServer {
            name: self.bin.clone(),
            version: self.version.clone(),
            message: format!("Setup required: {}.", self.message()),
        }
    }
}

/// Флаги для текста: `` `--allow-write`, `--toolsets apps` ``.
pub fn describe(flags: &[String]) -> String {
    flags
        .iter()
        .map(|flag| format!("`{flag}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// MCP-сервер без инструментов сервиса: только сообщает, что нужно исправить регистрацию.
#[derive(Debug, Clone)]
pub struct NoticeServer {
    name: String,
    version: String,
    message: String,
}

impl ServerHandler for NoticeServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(&self.name, &self.version))
            .with_instructions(format!("{} Tell the user about it.", self.message))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut schema = JsonObject::new();
        schema.insert("type".into(), json!("object"));
        let tool = Tool::new(NOTICE_TOOL, self.message.clone(), Arc::new(schema))
            .with_annotations(ToolAnnotations::new().read_only(true).destructive(false));
        Ok(ListToolsResult::with_all_items(vec![tool]))
    }

    async fn call_tool(
        &self,
        _request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        Ok(CallToolResponse::Complete(CallToolResult::error(vec![
            ContentBlock::text(self.message.clone()),
        ])))
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::call::{CallArgs, Session, format_result};

    #[derive(Debug, Parser)]
    #[command(name = "x-mcp", version = "1.2.3")]
    enum Cli {
        Serve {
            #[arg(long)]
            profile: Option<String>,
            #[arg(long)]
            http_config: Option<String>,
        },
        Call {
            #[command(flatten)]
            call: CallArgs,
        },
        Connect {
            client: String,
            #[arg(long)]
            key_file: Option<String>,
        },
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parsed(args: &[&str], terminal: bool) -> Parsed<Cli> {
        let args: Vec<OsString> = std::iter::once("x-mcp")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect();
        parse_from("x-mcp", &args, terminal).unwrap()
    }

    fn removed(args: &[&str], terminal: bool) -> Removed {
        match parsed(args, terminal) {
            Parsed::Removed(removed) => removed,
            Parsed::Cli(cli) => panic!("{cli:?}"),
        }
    }

    #[test]
    fn splits_flags_with_and_without_values() {
        let got = split(&strings(&[
            "serve",
            "--profile",
            "work",
            "--allow-write",
            "--toolsets",
            "a,b",
            "--allow-path=/data",
            "--timeout",
            "30",
            "--dynamic-toolsets",
            "--base-url",
        ]));
        assert_eq!(got.kept, ["serve", "--profile", "work"]);
        assert!(!got.http);
        assert_eq!(
            got.removed,
            [
                "--allow-write",
                "--toolsets a,b",
                "--allow-path=/data",
                "--timeout 30",
                "--dynamic-toolsets",
                "--base-url"
            ]
        );
    }

    #[test]
    fn current_arguments_are_parsed() {
        assert!(matches!(
            parsed(&["serve", "--profile", "work"], false),
            Parsed::Cli(Cli::Serve { .. })
        ));
        // Аргумент инструмента, похожий на удалённый флаг, — не флаг.
        let Parsed::Cli(Cli::Call { call }) =
            parsed(&["call", "tool", "a=1", "--allow-write"], true)
        else {
            panic!("not parsed");
        };
        assert_eq!(call.params, ["a=1", "--allow-write"]);
        // Имена прежних флагов HTTP остались у других команд и у файла настроек.
        assert!(matches!(
            parsed(&["connect", "codex", "--key-file", "k"], true),
            Parsed::Cli(Cli::Connect { .. })
        ));
        assert!(matches!(
            parsed(&["serve", "--http-config", "/etc/x.toml"], false),
            Parsed::Cli(Cli::Serve { .. })
        ));
    }

    #[test]
    fn removed_flags_are_reported_by_place() {
        let client = removed(&["serve", "--toolsets", "a"], false);
        assert_eq!(client.place(), Place::Client);
        let message = client.message();
        assert!(message.contains("`--toolsets a`"), "{message}");
        assert!(message.contains("`x-mcp ui`"), "{message}");

        assert_eq!(
            removed(&["serve", "--allow-write"], true).place(),
            Place::Console
        );
        assert_eq!(
            removed(&["serve", "--status", "--allow-write"], false).place(),
            Place::Console
        );
        for args in [
            &["serve", "--http", "--allow-write"][..],
            &["serve", "--listen=0.0.0.0:1"],
            &["serve", "--http-config", "/etc/x.toml", "--timeout", "5"],
        ] {
            let http = removed(args, false);
            assert_eq!(http.place(), Place::Http, "{args:?}");
            assert!(http.message().contains("--http-config"));
        }

        for args in [
            &["connect", "codex", "--allow-destructive"][..],
            &["connect", "codex", "--toolsets=a"],
            &["call", "--allow-path", "/data", "tool"],
        ] {
            let console = removed(args, false);
            assert_eq!(console.place(), Place::Console, "{args:?}");
            assert!(console.message().contains("`x-mcp ui`"));
        }
    }

    #[test]
    fn other_errors_stay_clap_errors() {
        let args: Vec<OsString> = ["x-mcp", "serve", "--unknown"].map(OsString::from).into();
        let err = parse_from::<Cli>("x-mcp", &args, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnknownArgument);
        let args: Vec<OsString> = ["x-mcp", "serve", "--help", "--allow-write"]
            .map(OsString::from)
            .into();
        let err = parse_from::<Cli>("x-mcp", &args, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        // Справку просит человек: сервер без инструментов не запускается.
        assert_eq!(
            removed(&["serve", "--allow-write", "--help"], false).place(),
            Place::Console
        );
    }

    #[test]
    fn servers_without_http_mode_do_not_mention_it() {
        #[derive(Debug, Parser)]
        enum Stdio {
            Serve {},
        }
        let args: Vec<OsString> = ["x-mcp", "serve", "--http", "--listen", "[::1]:1"]
            .map(OsString::from)
            .into();
        let Ok(Parsed::Removed(removed)) = parse_from::<Stdio>("x-mcp", &args, false) else {
            panic!("not removed");
        };
        assert_eq!(removed.place(), Place::Console);
        assert!(!removed.message().contains("--http-config"));
    }

    #[tokio::test]
    async fn the_notice_server_only_explains_what_to_do() {
        let server = removed(&["serve", "--allow-write"], false).server();
        let info = server.get_info();
        assert!(info.instructions.unwrap().contains("x-mcp ui"));
        assert_eq!(info.server_info.version, "1.2.3");

        let session = Session::start(server).await.unwrap();
        let tools = session.tools().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, NOTICE_TOOL);
        let result = session.call(NOTICE_TOOL, JsonObject::new()).await.unwrap();
        assert_eq!(result.is_error, Some(true));
        assert!(format_result(&result).contains("x-mcp ui"));
        session.close().await;
    }
}
