//! Вызов инструментов сервера из консоли (`<бинарник> call`).
//!
//! Сервер поднимается в том же процессе и вызывается настоящим MCP-клиентом `rmcp` через
//! канал в памяти. Поэтому `call` проходит тот же путь, что и запрос агента: регистрация
//! инструментов по уровню доступа, проверка аргументов, вырезание секретов из ответа.
//! Сервер для `call` собирает сам бинарник — с теми же правами профиля, что и `serve`
//! (см. [`crate::access`] и [`crate::approval`]); `call` прав не добавляет.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, Read, Write};

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock, JsonObject, Tool};
use rmcp::service::{RoleClient, RoleServer, RunningService, Service, ServiceError};
use serde_json::Value;

use crate::access::AccessLevel;

/// Размер канала в памяти между клиентом и сервером. Ответы ограничивает сам сервер
/// (`max_response_bytes` в настройках), канал лишь не должен быть узким местом.
const CHANNEL_BYTES: usize = 4 * 1024 * 1024;

/// Аргументы `call`. Бинарник встраивает их в свою команду (`#[command(flatten)]`) рядом
/// с `--profile`; других параметров у `call` нет.
///
/// Параметры (`--args`, `--schema`, `--yes`, `--profile`) пишутся до первого аргумента
/// инструмента: всё после него — аргументы инструмента.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct CallArgs {
    /// Tool to call. Without it, list the tools the profile can use.
    #[arg(value_name = "TOOL")]
    pub tool: Option<String>,
    /// Tool arguments as `name=value` or `name:=JSON`. A value given with `=` is parsed
    /// by the tool's schema: numbers, booleans, JSON arrays and objects where the schema
    /// expects them, comma-separated lists for arrays of strings, a string otherwise.
    /// `name:=JSON` always parses the value as JSON.
    #[arg(value_name = "ARG", trailing_var_arg = true)]
    pub params: Vec<String>,
    /// All tool arguments as one JSON object; `-` reads it from stdin. Arguments given as
    /// `name=value` are added to it.
    #[arg(long, value_name = "JSON")]
    pub args: Option<String>,
    /// Print the input schema of the tool instead of calling it.
    #[arg(long)]
    pub schema: bool,
    /// Call a destructive tool without asking for confirmation.
    #[arg(long)]
    pub yes: bool,
    /// Print the raw MCP result (content, structuredContent, isError) as JSON.
    #[arg(long)]
    pub raw: bool,
}

/// MCP-сессия с сервером в этом же процессе.
pub struct Session {
    client: RunningService<RoleClient, ()>,
}

impl Session {
    /// Запускает `server` в фоновой задаче tokio и подключается к нему.
    pub async fn start<S>(server: S) -> Result<Self, CallError>
    where
        S: Service<RoleServer> + Send + 'static,
    {
        let (server_io, client_io) = tokio::io::duplex(CHANNEL_BYTES);
        tokio::spawn(async move {
            // Ошибку инициализации сервера клиент увидит сам: соединение закроется.
            if let Ok(running) = server.serve(server_io).await {
                let _ = running.waiting().await;
            }
        });
        let client = ().serve(client_io).await.map_err(|err| CallError::Start(err.to_string()))?;
        Ok(Self { client })
    }

    /// Все инструменты сервера.
    pub async fn tools(&self) -> Result<Vec<Tool>, CallError> {
        self.client.list_all_tools().await.map_err(protocol_error)
    }

    /// Вызывает инструмент. Ошибка инструмента (`isError: true`) — это успешный ответ с
    /// флагом, а не [`CallError`].
    pub async fn call(
        &self,
        name: &str,
        arguments: JsonObject,
    ) -> Result<CallToolResult, CallError> {
        self.client
            .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(arguments))
            .await
            .map_err(protocol_error)
    }

    /// Закрывает сессию.
    pub async fn close(self) {
        let _ = self.client.cancel().await;
    }
}

fn protocol_error(err: ServiceError) -> CallError {
    CallError::Protocol(err.to_string())
}

/// Ввод-вывод `call`: отдельно, чтобы команду можно было проверить тестами без терминала.
pub trait CallIo {
    /// Куда печатать результат (stdout).
    fn out(&mut self) -> &mut dyn Write;
    /// Читает stdin целиком (для `--args -`).
    fn read_stdin(&mut self) -> io::Result<String>;
    /// Спрашивает подтверждение. Без терминала — `Ok(false)`.
    fn confirm(&mut self, question: &str) -> io::Result<bool>;
}

/// Ввод-вывод через терминал процесса. Вопрос задаётся в stderr: stdout остаётся для
/// результата, который могут перенаправить в файл или `jq`.
pub struct TerminalIo {
    stdout: io::Stdout,
}

impl Default for TerminalIo {
    fn default() -> Self {
        Self {
            stdout: io::stdout(),
        }
    }
}

impl CallIo for TerminalIo {
    fn out(&mut self) -> &mut dyn Write {
        &mut self.stdout
    }

    fn read_stdin(&mut self) -> io::Result<String> {
        let mut text = String::new();
        io::stdin().read_to_string(&mut text)?;
        Ok(text)
    }

    fn confirm(&mut self, question: &str) -> io::Result<bool> {
        use std::io::IsTerminal;
        if !io::stdin().is_terminal() {
            return Ok(false);
        }
        let mut stderr = io::stderr();
        write!(stderr, "{question} [y/N] ")?;
        stderr.flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
    }
}

/// Чем закончился `call`. Бинарник превращает это в код выхода.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOutcome {
    /// Список, схема или успешный вызов.
    Success,
    /// Инструмент вернул `isError: true` (например, ошибку API); результат напечатан.
    ToolError,
}

impl CallOutcome {
    /// Код выхода процесса: 0 или 1.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::ToolError => 1,
        }
    }
}

/// Выполняет `call`: список инструментов, схема или вызов.
pub async fn run(
    session: &Session,
    args: &CallArgs,
    io: &mut dyn CallIo,
) -> Result<CallOutcome, CallError> {
    let tools = session.tools().await?;
    let Some(name) = args.tool.as_deref() else {
        if !args.params.is_empty() || args.args.is_some() {
            return Err(CallError::Usage(
                "give the tool name before its arguments".into(),
            ));
        }
        write_out(io, &format_tool_list(&tools))?;
        return Ok(CallOutcome::Success);
    };
    let tool = find_tool(&tools, name)?;
    if args.schema {
        write_out(io, &pretty(&Value::Object((*tool.input_schema).clone())))?;
        return Ok(CallOutcome::Success);
    }
    let base = match args.args.as_deref() {
        None => JsonObject::new(),
        Some("-") => parse_object(&io.read_stdin().map_err(CallError::Io)?)?,
        Some(text) => parse_object(text)?,
    };
    let arguments = parse_params(base, &args.params, &tool.input_schema)?;
    if tool_access(tool) == AccessLevel::Destructive && !args.yes {
        let question = format!("`{name}` is destructive. Call it?");
        if !io.confirm(&question).map_err(CallError::Io)? {
            return Err(CallError::NotConfirmed(name.to_owned()));
        }
    }
    let result = session.call(name, arguments).await?;
    let text = if args.raw {
        pretty(&serde_json::to_value(&result).map_err(|err| CallError::Protocol(err.to_string()))?)
    } else {
        format_result(&result)
    };
    write_out(io, &text)?;
    Ok(if result.is_error == Some(true) {
        CallOutcome::ToolError
    } else {
        CallOutcome::Success
    })
}

fn write_out(io: &mut dyn CallIo, text: &str) -> Result<(), CallError> {
    let out = io.out();
    out.write_all(text.as_bytes()).map_err(CallError::Io)?;
    if !text.ends_with('\n') {
        out.write_all(b"\n").map_err(CallError::Io)?;
    }
    out.flush().map_err(CallError::Io)
}

/// Уровень доступа инструмента по его аннотациям (`readOnlyHint`, `destructiveHint`).
/// Без аннотаций — удаление: так MCP-клиенты трактуют инструмент без подсказок.
pub fn tool_access(tool: &Tool) -> AccessLevel {
    match &tool.annotations {
        Some(a) if a.read_only_hint == Some(true) => AccessLevel::Read,
        Some(a) if a.destructive_hint == Some(true) => AccessLevel::Destructive,
        Some(a) if a.destructive_hint == Some(false) => AccessLevel::Write,
        // В MCP `destructiveHint` по умолчанию `true` для инструментов не только чтения.
        _ => AccessLevel::Destructive,
    }
}

/// Первая строка описания инструмента.
pub fn tool_summary(tool: &Tool) -> &str {
    tool.description
        .as_deref()
        .and_then(|text| text.lines().find(|line| !line.trim().is_empty()))
        .unwrap_or("")
        .trim()
}

fn find_tool<'a>(tools: &'a [Tool], name: &str) -> Result<&'a Tool, CallError> {
    if let Some(tool) = tools.iter().find(|tool| tool.name == name) {
        return Ok(tool);
    }
    let needle = name.to_lowercase();
    let similar: Vec<String> = tools
        .iter()
        .map(|tool| tool.name.to_string())
        .filter(|candidate| {
            let candidate = candidate.to_lowercase();
            candidate.contains(&needle) || needle.contains(&candidate)
        })
        .take(5)
        .collect();
    Err(CallError::UnknownTool {
        name: name.to_owned(),
        similar,
    })
}

/// Таблица инструментов: имя, уровень доступа, первая строка описания.
pub fn format_tool_list(tools: &[Tool]) -> String {
    let mut tools: Vec<&Tool> = tools.iter().collect();
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    let width = tools.iter().map(|tool| tool.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for tool in tools {
        let _ = writeln!(
            out,
            "{:<width$}  {:<11}  {}",
            tool.name,
            tool_access(tool).as_str(),
            tool_summary(tool)
        );
    }
    if out.is_empty() {
        out.push_str("no tools\n");
    }
    out
}

/// Результат вызова для человека: текстовые блоки (JSON — с отступами), прочие блоки —
/// одной строкой. Если текста нет, печатается `structuredContent`.
pub fn format_result(result: &CallToolResult) -> String {
    let mut parts = Vec::new();
    for block in &result.content {
        match block {
            ContentBlock::Text(text) => {
                parts.push(match serde_json::from_str::<Value>(&text.text) {
                    Ok(value) if value.is_object() || value.is_array() => pretty(&value),
                    _ => text.text.clone(),
                })
            }
            ContentBlock::Image(image) => parts.push(format!(
                "[image {}, {} bytes base64]",
                image.mime_type,
                image.data.len()
            )),
            ContentBlock::Audio(audio) => parts.push(format!(
                "[audio {}, {} bytes base64]",
                audio.mime_type,
                audio.data.len()
            )),
            other => parts.push(
                serde_json::to_value(other)
                    .map(|value| pretty(&value))
                    .unwrap_or_else(|_| "[content]".into()),
            ),
        }
    }
    if parts.is_empty()
        && let Some(structured) = &result.structured_content
    {
        parts.push(pretty(structured));
    }
    parts.join("\n")
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

fn parse_object(text: &str) -> Result<JsonObject, CallError> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(CallError::Usage("--args must be a JSON object".into())),
        Err(err) => Err(CallError::Usage(format!("--args is not valid JSON: {err}"))),
    }
}

/// Добавляет к `base` аргументы `name=value` и `name:=JSON`. Повтор имени — ошибка.
pub fn parse_params(
    mut base: JsonObject,
    params: &[String],
    schema: &JsonObject,
) -> Result<JsonObject, CallError> {
    let mut seen = BTreeSet::new();
    for param in params {
        let (name, value) = if let Some((name, json)) = param.split_once(":=") {
            let value = serde_json::from_str(json)
                .map_err(|err| CallError::Usage(format!("`{name}:=` needs a JSON value: {err}")))?;
            (name, value)
        } else if let Some((name, text)) = param.split_once('=') {
            (name, coerce(text, property_schema(schema, name)))
        } else {
            return Err(CallError::Usage(format!(
                "argument `{param}` must be `name=value` or `name:=JSON`"
            )));
        };
        if name.is_empty() {
            return Err(CallError::Usage(format!("argument `{param}` has no name")));
        }
        if !seen.insert(name.to_owned()) || base.contains_key(name) {
            return Err(CallError::Usage(format!(
                "argument `{name}` is given twice"
            )));
        }
        base.insert(name.to_owned(), value);
    }
    Ok(base)
}

fn property_schema<'a>(schema: &'a JsonObject, name: &str) -> Option<&'a Value> {
    schema.get("properties")?.get(name)
}

/// Типы JSON Schema свойства: `type` строкой или массивом.
fn schema_types(schema: &Value) -> Vec<&str> {
    match schema.get("type") {
        Some(Value::String(kind)) => vec![kind.as_str()],
        Some(Value::Array(kinds)) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Значение `name=value` по схеме свойства. Строка остаётся строкой, если схема её
/// допускает или схемы нет: так `bundleId=123` не превращается в число.
fn coerce(text: &str, schema: Option<&Value>) -> Value {
    let Some(schema) = schema else {
        return Value::String(text.to_owned());
    };
    let types = schema_types(schema);
    if types.is_empty() || types.contains(&"string") {
        return Value::String(text.to_owned());
    }
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        let fits = match &value {
            Value::Bool(_) => types.contains(&"boolean"),
            Value::Number(n) => {
                types.contains(&"number")
                    || (types.contains(&"integer") && (n.is_i64() || n.is_u64()))
            }
            Value::Array(_) => types.contains(&"array"),
            Value::Object(_) => types.contains(&"object"),
            Value::Null => types.contains(&"null"),
            Value::String(_) => false,
        };
        if fits {
            return value;
        }
    }
    if types.contains(&"array") {
        // `include=builds,appStoreVersions` для массива строк.
        return Value::Array(
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_owned()))
                .collect(),
        );
    }
    // Не подошло: пусть сервер сам скажет, что не так.
    Value::String(text.to_owned())
}

/// Ошибки `call`. Тексты — для пользователя CLI, поэтому по-английски.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("cannot start the server in this process: {0}")]
    Start(String),
    #[error("MCP request failed: {0}")]
    Protocol(String),
    #[error("{}", unknown_tool_message(name, similar))]
    UnknownTool { name: String, similar: Vec<String> },
    #[error("{0}")]
    Usage(String),
    #[error("`{0}` is destructive and was not confirmed; pass --yes to call it without asking")]
    NotConfirmed(String),
    #[error("{0}")]
    Io(io::Error),
}

fn unknown_tool_message(name: &str, similar: &[String]) -> String {
    let mut message = format!(
        "no tool `{name}` for this profile (its access level or toolsets may not include it)"
    );
    if !similar.is_empty() {
        let _ = write!(message, "; similar: {}", similar.join(", "));
    }
    message
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rmcp::model::{CallToolResponse, ListToolsResult, PaginatedRequestParams, ToolAnnotations};
    use rmcp::service::RequestContext;
    use rmcp::{ErrorData, ServerHandler};
    use serde_json::json;

    use super::*;

    /// Сервер для тестов: `echo` (чтение) возвращает аргументы, `drop` (удаление) — `ok`,
    /// `fail` — ошибку инструмента.
    #[derive(Clone)]
    struct TestServer;

    fn schema(value: Value) -> Arc<JsonObject> {
        match value {
            Value::Object(map) => Arc::new(map),
            _ => unreachable!(),
        }
    }

    fn tools() -> Vec<Tool> {
        vec![
            Tool::new(
                "echo",
                "Returns the arguments.\nSecond line.",
                schema(json!({
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer"},
                        "flag": {"type": "boolean"},
                        "include": {"type": "array", "items": {"type": "string"}},
                        "id": {"type": "string"},
                        "filter.name": {"type": ["string", "null"]}
                    }
                })),
            )
            .with_annotations(ToolAnnotations::new().read_only(true)),
            Tool::new("drop", "Deletes it.", schema(json!({"type": "object"})))
                .with_annotations(ToolAnnotations::new().read_only(false).destructive(true)),
            Tool::new("fail", "Always fails.", schema(json!({"type": "object"})))
                .with_annotations(ToolAnnotations::new().read_only(false).destructive(false)),
        ]
    }

    impl ServerHandler for TestServer {
        async fn list_tools(
            &self,
            _request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, ErrorData> {
            Ok(ListToolsResult::with_all_items(tools()))
        }

        async fn call_tool(
            &self,
            request: CallToolRequestParams,
            _context: RequestContext<RoleServer>,
        ) -> Result<CallToolResponse, ErrorData> {
            let result = match request.name.as_ref() {
                "echo" => CallToolResult::success(vec![ContentBlock::text(
                    Value::Object(request.arguments.unwrap_or_default()).to_string(),
                )]),
                "drop" => CallToolResult::success(vec![ContentBlock::text("ok")]),
                _ => CallToolResult::error(vec![ContentBlock::text("HTTP 404")]),
            };
            Ok(CallToolResponse::Complete(result))
        }
    }

    #[derive(Default)]
    struct FakeIo {
        out: Vec<u8>,
        stdin: String,
        answer: bool,
        asked: Vec<String>,
    }

    impl CallIo for FakeIo {
        fn out(&mut self) -> &mut dyn Write {
            &mut self.out
        }
        fn read_stdin(&mut self) -> io::Result<String> {
            Ok(self.stdin.clone())
        }
        fn confirm(&mut self, question: &str) -> io::Result<bool> {
            self.asked.push(question.to_owned());
            Ok(self.answer)
        }
    }

    impl FakeIo {
        fn text(&self) -> String {
            String::from_utf8(self.out.clone()).unwrap()
        }
    }

    fn call_args(tool: Option<&str>, params: &[&str]) -> CallArgs {
        CallArgs {
            tool: tool.map(str::to_owned),
            params: params.iter().map(|p| (*p).to_owned()).collect(),
            ..Default::default()
        }
    }

    async fn session() -> Session {
        Session::start(TestServer).await.unwrap()
    }

    #[tokio::test]
    async fn lists_tools_with_their_access() {
        let session = session().await;
        let mut io = FakeIo::default();
        run(&session, &call_args(None, &[]), &mut io).await.unwrap();
        let text = io.text();
        assert!(
            text.contains("echo  read         Returns the arguments."),
            "{text}"
        );
        assert!(text.contains("drop  destructive  Deletes it."), "{text}");
        assert!(text.contains("fail  write"), "{text}");
        assert!(!text.contains("Second line"), "{text}");
        session.close().await;
    }

    #[tokio::test]
    async fn arguments_are_parsed_by_the_schema() {
        let session = session().await;
        let mut io = FakeIo::default();
        let args = call_args(
            Some("echo"),
            &[
                "limit=10",
                "flag=true",
                "include=builds, apps",
                "id=123",
                "filter.name=x",
                "extra:={\"a\":1}",
            ],
        );
        assert_eq!(
            run(&session, &args, &mut io).await.unwrap(),
            CallOutcome::Success
        );
        let echoed: Value = serde_json::from_str(&io.text()).unwrap();
        assert_eq!(
            echoed,
            json!({
                "limit": 10,
                "flag": true,
                "include": ["builds", "apps"],
                "id": "123",
                "filter.name": "x",
                "extra": {"a": 1}
            })
        );
    }

    #[tokio::test]
    async fn json_arguments_come_from_args_or_stdin() {
        let session = session().await;
        let mut io = FakeIo {
            stdin: r#"{"limit": 5}"#.into(),
            ..Default::default()
        };
        let args = CallArgs {
            args: Some("-".into()),
            ..call_args(Some("echo"), &["id=7"])
        };
        run(&session, &args, &mut io).await.unwrap();
        let echoed: Value = serde_json::from_str(&io.text()).unwrap();
        assert_eq!(echoed, json!({"limit": 5, "id": "7"}));

        let twice = CallArgs {
            args: Some(r#"{"id": "1"}"#.into()),
            ..call_args(Some("echo"), &["id=2"])
        };
        let err = run(&session, &twice, &mut FakeIo::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("given twice"), "{err}");
    }

    #[tokio::test]
    async fn destructive_tools_ask_first() {
        let session = session().await;
        let mut io = FakeIo::default();
        let err = run(&session, &call_args(Some("drop"), &[]), &mut io)
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::NotConfirmed(_)));
        assert_eq!(io.asked.len(), 1);
        assert!(io.text().is_empty());

        let mut io = FakeIo {
            answer: true,
            ..Default::default()
        };
        run(&session, &call_args(Some("drop"), &[]), &mut io)
            .await
            .unwrap();
        assert_eq!(io.text(), "ok\n");

        let mut io = FakeIo::default();
        let yes = CallArgs {
            yes: true,
            ..call_args(Some("drop"), &[])
        };
        run(&session, &yes, &mut io).await.unwrap();
        assert!(io.asked.is_empty());
    }

    #[tokio::test]
    async fn tool_errors_are_printed_and_reported() {
        let session = session().await;
        let mut io = FakeIo::default();
        let outcome = run(&session, &call_args(Some("fail"), &[]), &mut io)
            .await
            .unwrap();
        assert_eq!(outcome, CallOutcome::ToolError);
        assert_eq!(outcome.exit_code(), 1);
        assert_eq!(io.text(), "HTTP 404\n");

        let mut io = FakeIo::default();
        let raw = CallArgs {
            raw: true,
            ..call_args(Some("fail"), &[])
        };
        run(&session, &raw, &mut io).await.unwrap();
        let value: Value = serde_json::from_str(&io.text()).unwrap();
        assert_eq!(value["isError"], json!(true));
    }

    #[tokio::test]
    async fn unknown_tools_suggest_similar_names() {
        let session = session().await;
        let err = run(
            &session,
            &call_args(Some("ech"), &[]),
            &mut FakeIo::default(),
        )
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("no tool `ech`") && text.contains("echo"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn schema_is_printed() {
        let session = session().await;
        let mut io = FakeIo::default();
        let args = CallArgs {
            schema: true,
            ..call_args(Some("echo"), &[])
        };
        run(&session, &args, &mut io).await.unwrap();
        let value: Value = serde_json::from_str(&io.text()).unwrap();
        assert_eq!(value["properties"]["limit"]["type"], json!("integer"));
    }

    #[test]
    fn bad_params_are_usage_errors() {
        let schema = JsonObject::new();
        for bad in ["novalue", "=x", "a:=nojson"] {
            assert!(matches!(
                parse_params(JsonObject::new(), &[bad.to_owned()], &schema),
                Err(CallError::Usage(_))
            ));
        }
    }

    #[test]
    fn tools_without_annotations_count_as_destructive() {
        let tool = Tool::new("x", "", schema(json!({"type": "object"})));
        assert_eq!(tool_access(&tool), AccessLevel::Destructive);
    }
}
