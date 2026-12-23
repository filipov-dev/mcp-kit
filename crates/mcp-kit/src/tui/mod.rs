//! TUI профилей (`<бинарник> ui`): профили, их настройки, права, одобрение, регистрации в
//! MCP-клиентах, права ключа в кабинете и инструменты.
//!
//! Общее здесь, сервисное — в [`ServiceAdapter`], который реализует бинарник: как читать и
//! писать профили, что показать о ключе, как проверить ключ в кабинете, как собрать сервер.
//!
//! Настройки `serve` через stdio меняются только здесь: флагов для них нет. На macOS
//! сохранение прав шире одобренных просит Touch ID или пароль пользователя (см.
//! [`crate::approval`]).

mod app;
mod editor;
mod view;

use std::future::Future;
use std::io::{self, IsTerminal};
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyEventKind};
use rmcp::model::{CallToolResult, JsonObject, Tool};

use crate::approval;
use crate::registrations::{self, ConfigPaths, Registration, ServerIdentity};
use crate::settings::{ProfileConfig, SettingsSpec};

pub use app::{App, Command, Focus, GroupsChecklist, Input, Tab};
pub use editor::Row;

/// Строка «название: значение» в карточке профиля или ответе кабинета.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    pub value: String,
}

impl Field {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

/// Профиль для TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileView {
    /// Имя профиля.
    pub name: String,
    /// Настройки, записанные в профиле.
    pub config: ProfileConfig,
    /// Учётная запись профиля и состояние ключа (без секретов): организация, регион, Key ID
    /// (замаскированный), «ключ в хранилище: да».
    pub fields: Vec<Field>,
}

/// Группа прав на вкладке Groups: имя и признаки для рисования.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTab {
    /// Имя группы.
    pub name: String,
    /// Содержимое группы сохранено в хранилище; иначе группа ничего не выдаёт.
    pub saved: bool,
    /// На группу ссылается связка какого-то агента: пока ссылка есть, удалять нельзя.
    pub referenced: bool,
}

/// Строка содержимого группы на вкладке Groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    /// Ключ строки (`level`, `toolsets`).
    pub key: String,
    /// Текущее значение; у мультивыбора — выбранные значения через запятую.
    pub value: String,
    /// Допустимые значения: `Enter` циклит их. Пусто — строка вводится текстом.
    pub choices: Vec<String>,
    /// Мультивыбор: `Enter` открывает чеклист по `choices`, значение — выбранные
    /// через запятую. Цикл и текстовый ввод для такой строки не используются.
    pub multi: bool,
    /// Варианты строки живые: `Enter` спрашивает адаптер
    /// ([`ServiceAdapter::group_choices`]) — например, актуальные пути страниц
    /// для `exclude paths`. Статические `choices` у такой строки не используются.
    pub dynamic: bool,
}

/// Сервисная часть TUI. Методы с сетью — асинхронные: TUI показывает «checking…» и ждёт.
///
/// Сервер для [`ServiceAdapter::tools`] и [`ServiceAdapter::call_tool`] собирается как в
/// `serve`: настройки профиля, права из [`crate::approval::resolve`]; наборы —
/// [`ProfileConfig::console_toolsets`].
///
/// Методы агентского доступа ([`ServiceAdapter::agents`], [`ServiceAdapter::groups`] и
/// соседние) работают через [`crate::access::bindings`], [`crate::access::groups`] и
/// [`crate::access::registry`]; по умолчанию возвращают ошибку — сервер без этой части
/// показывает «not supported».
pub trait ServiceAdapter {
    /// Имя бинарника: `appstore-connect-mcp`.
    fn bin(&self) -> &str;
    /// Название сервиса: `App Store Connect`.
    fn service_name(&self) -> &str;
    /// Как узнать свои регистрации в MCP-клиентах.
    fn identity(&self) -> ServerIdentity<'_>;
    /// Профили из `profiles.toml`.
    fn load_profiles(&self) -> Result<Vec<ProfileView>, String>;
    /// Какие настройки есть у сервера.
    fn settings(&self) -> SettingsSpec;
    /// Проверяет настройки так же, как запуск `serve`: наборы существуют, файлы
    /// пользовательских инструментов читаются, значения разрешений верны. Вызывается до
    /// одобрения прав и записи, чтобы не сохранить то, с чем сервер не запустится.
    fn check_config(&self, config: &ProfileConfig) -> Result<(), String>;
    /// Записывает настройки профиля в `profiles.toml`, не трогая остальные поля.
    fn save_config(&self, profile: &str, config: &ProfileConfig) -> Result<(), String>;
    /// Что известно о ключе в кабинете сервиса: пользователь токена, роли ключа, права
    /// сервисного аккаунта. Без секретов.
    fn check_account(&self, profile: &str) -> impl Future<Output = Result<Vec<Field>, String>>;
    /// Инструменты, которые профиль даст агенту.
    fn tools(&self, profile: &str) -> impl Future<Output = Result<Vec<Tool>, String>>;
    /// Вызывает инструмент с правами профиля.
    fn call_tool(
        &self,
        profile: &str,
        tool: &str,
        arguments: JsonObject,
    ) -> impl Future<Output = Result<CallToolResult, String>>;
    /// Живые варианты для строки `key` группы `name`: источник опрашивается в момент
    /// `Enter` (например, дерево страниц для `exclude paths` — новые страницы
    /// появляются без перелогина). По умолчанию — не поддерживается.
    fn group_choices(
        &self,
        _profile: &str,
        _name: &str,
        _key: &str,
    ) -> impl Future<Output = Result<Vec<String>, String>> {
        async { Err("not supported".into()) }
    }
    /// Регистрирует профиль в клиенте заново с [`Registration::repaired_args`].
    /// Только для записей [`Registration::is_stdio_serve`]; профиля может и не быть в
    /// `profiles.toml`. Ответ и ошибка показываются в окне: если из записи ушли флаги,
    /// перечислите их ([`crate::removed::describe`]).
    fn reregister(&self, registration: &Registration) -> Result<String, String>;
    /// Применяет ли сервер изменения настроек и прав живому процессу (без
    /// перезапуска MCP-клиента). Влияет только на тексты статусов TUI.
    fn applies_live(&self) -> bool {
        false
    }
    /// Переименовывает профиль `old` в `new`: настройки, ключ в хранилище, одобренные
    /// права и всё, что привязано к имени. Регистрации в клиентах лучше обновить здесь
    /// же; сообщение в ответе показывается после переименования. По умолчанию — не
    /// поддерживается.
    fn rename_profile(&self, old: &str, new: &str) -> Result<String, String> {
        let _ = (old, new);
        Err(format!(
            "renaming is not supported for `{}`; create a new profile and delete the old one",
            self.bin()
        ))
    }
    /// Удаляет профиль: одобренные права, секреты и запись `profiles.toml`. Порядок —
    /// сначала одобрения ([`crate::approval::forget`]): сбой удаления не оставляет
    /// профиль без прав с живыми секретами, повтор безопасен. Регистрации в клиентах
    /// не трогаются: записи, всё ещё указывающие на профиль, перечисляются в ответе.
    /// По умолчанию — не поддерживается.
    fn delete_profile(&self, name: &str) -> Result<String, String> {
        let _ = name;
        Err(format!(
            "profile deletion is not supported for `{}`; use the command line of the server",
            self.bin()
        ))
    }
    /// Агенты профиля для вкладки Agents: записи `agents.toml` ([`crate::access::registry`])
    /// плюс связанные без записи, с их группами ([`crate::access::bindings::entries`]).
    fn agents(&self, profile: &str) -> Result<Vec<crate::access::bindings::AgentEntry>, String> {
        let _ = profile;
        Err("not supported".into())
    }
    /// Сохраняет группы агента `agent` на профиле: связки остальных агентов остаются как
    /// были, пустой набор снимает связку ([`crate::access::bindings::save_bindings_with`]).
    /// Расширение прав просит подтверждение владельца.
    fn save_agent_groups(
        &self,
        profile: &str,
        agent: &str,
        groups: &[String],
    ) -> Result<(), String> {
        let _ = (profile, agent, groups);
        Err("not supported".into())
    }
    /// Удаляет запись агента из списка (`agents.toml`); `false` — записи не было.
    fn forget_agent(&self, key: &str) -> Result<bool, String> {
        let _ = key;
        Err("not supported".into())
    }
    /// Группы для вкладки Groups: реестр ([`crate::access::groups`]) плюс группы из связок,
    /// с признаками «содержимое сохранено» и «есть связка».
    fn groups(&self) -> Result<Vec<GroupTab>, String> {
        Err("not supported".into())
    }
    /// Создаёт группу в реестре.
    fn add_group(&self, name: &str) -> Result<(), String> {
        let _ = name;
        Err("not supported".into())
    }
    /// Удаляет группу из реестра вместе с содержимым из хранилища. Группа, на которую
    /// ссылаются связки, удаляться не должна.
    fn delete_group(&self, name: &str) -> Result<(), String> {
        let _ = name;
        Err("not supported".into())
    }
    /// Содержимое группы для вкладки Groups: строки «ключ — значение» с допустимыми
    /// значениями. Профиль нужен для выбора из его данных (например, пути
    /// `allow_path` этого профиля как варианты мультивыбора).
    fn load_group(&self, profile: &str, name: &str) -> Result<Vec<GroupRow>, String> {
        let _ = (profile, name);
        Err("not supported".into())
    }
    /// Сохраняет содержимое группы: пары «ключ — значение» из черновика строк.
    fn save_group(&self, name: &str, values: &[(String, String)]) -> Result<(), String> {
        let _ = (name, values);
        Err("not supported".into())
    }
}

/// Запускает TUI. Нужен терминал: без него — ошибка (агент, CI, перенаправленный вывод).
pub async fn run<A: ServiceAdapter>(adapter: &A) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(format!(
            "`{} ui` needs an interactive terminal",
            adapter.bin()
        )));
    }
    let mut app = App::new(adapter.bin(), adapter.service_name(), adapter.settings());
    reload(adapter, &mut app);
    let mut terminal = ratatui::init();
    let result = event_loop(adapter, &mut app, &mut terminal).await;
    ratatui::restore();
    result
}

async fn event_loop<A: ServiceAdapter>(
    adapter: &A,
    app: &mut App,
    terminal: &mut ratatui::DefaultTerminal,
) -> io::Result<()> {
    loop {
        terminal.draw(|frame| view::draw(frame, app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let command = app.handle_key(key);
        if command == Command::Quit {
            return Ok(());
        }
        if command != Command::None {
            // Долгие вызовы (сеть, Touch ID): сначала показать, что идёт работа.
            app.set_status(app::busy_message(&command));
            terminal.draw(|frame| view::draw(frame, app))?;
            execute(adapter, app, command).await;
        }
    }
}

/// Выполняет команду приложения. Отдельно от цикла событий, чтобы проверять тестами.
pub async fn execute<A: ServiceAdapter>(adapter: &A, app: &mut App, command: Command) {
    match command {
        Command::None | Command::Quit => {}
        Command::Reload => {
            reload(adapter, app);
            app.set_status("reloaded");
        }
        Command::SaveConfig { profile, config } => match save_config(adapter, &profile, &config) {
            Ok(message) => {
                // Список инструментов зависит от настроек: загрузить заново при открытии.
                app.tools.remove(&profile);
                reload(adapter, app);
                app.set_status(message);
            }
            // Черновик остаётся: его можно исправить и сохранить снова.
            Err(err) => app.set_status(format!("not saved: {err}")),
        },
        Command::CheckAccount { profile } => {
            let result = adapter.check_account(&profile).await;
            app.set_status(match &result {
                Ok(_) => "account checked".to_owned(),
                Err(err) => format!("account check failed: {err}"),
            });
            app.set_account(&profile, result);
        }
        Command::LoadTools { profile } => {
            let result = adapter.tools(&profile).await;
            app.set_status(match &result {
                Ok(tools) => format!("{} tools", tools.len()),
                Err(err) => format!("cannot list tools: {err}"),
            });
            app.set_tools(&profile, result);
        }
        Command::CallTool {
            profile,
            tool,
            arguments,
        } => {
            let result = adapter.call_tool(&profile, &tool, arguments).await;
            app.set_call_result(&tool, result);
        }
        Command::Reregister { registration } => {
            let (title, message) = match adapter.reregister(&registration) {
                Ok(message) => ("registered again", message),
                Err(err) => ("cannot register again", err),
            };
            reload(adapter, app);
            app.set_output(title, message);
        }
        Command::RenameProfile { old, new } => {
            match adapter.rename_profile(&old, &new) {
                Ok(note) => {
                    reload(adapter, app);
                    app.set_status(format!("profile `{old}` renamed to `{new}`{note}"));
                }
                Err(err) => {
                    // Черновика у списка профилей нет: нечего сохранять, имя осталось.
                    app.set_status(format!("not renamed: {err}"));
                }
            }
        }
        Command::DeleteProfile { name } => {
            match adapter.delete_profile(&name) {
                Ok(note) => {
                    reload(adapter, app);
                    app.set_status(format!("profile `{name}` deleted{note}"));
                }
                Err(err) => {
                    // Черновика у списка профилей нет: нечего сохранять, профиль остался.
                    app.set_status(format!("not deleted: {err}"));
                }
            }
        }
        Command::LoadAgents { profile } => {
            let agents = adapter.agents(&profile);
            app.set_status(match &agents {
                Ok(entries) => format!("{} agent(s)", entries.len()),
                Err(err) => format!("cannot list agents: {err}"),
            });
            load_agents(adapter, app, &profile, agents);
        }
        Command::SaveAgentGroups {
            profile,
            agent,
            groups,
        } => {
            match adapter.save_agent_groups(&profile, &agent, &groups) {
                Ok(()) => {
                    reload(adapter, app);
                    let agents = adapter.agents(&profile);
                    load_agents(adapter, app, &profile, agents);
                    let tail = if adapter.applies_live() {
                        "the running server applies them on its next call"
                    } else {
                        "restart the MCP client to apply"
                    };
                    app.set_status(format!("groups of `{agent}` saved: {tail}"));
                }
                // Отказ владельца или ошибка хранилища: действуют прежние связки.
                Err(err) => app.set_status(format!("not saved, the previous agents apply: {err}")),
            }
        }
        Command::ForgetAgent { key } => {
            let status = match adapter.forget_agent(&key) {
                Ok(true) => format!("agent `{key}` removed from the list"),
                Ok(false) => format!("no agent `{key}` in the list"),
                Err(err) => format!("not removed: {err}"),
            };
            reload(adapter, app);
            // Список агентов перечитывается: связанный без записи появился бы снова.
            let profile = app.current_name().unwrap_or_default();
            let agents = adapter.agents(&profile);
            load_agents(adapter, app, &profile, agents);
            app.set_status(status);
        }
        Command::LoadGroups => {
            app.set_groups(adapter.groups());
            load_group_rows(adapter, app);
        }
        Command::AddGroup { name } => match adapter.add_group(&name) {
            Ok(()) => {
                app.set_groups(adapter.groups());
                // Новая группа выбирается, её содержимое читается сразу.
                if let Some(index) = app.group_position(&name) {
                    app.group_selected = index;
                }
                load_group_rows(adapter, app);
                app.set_status(format!("group `{name}` created: save its contents with s"));
            }
            Err(err) => app.set_status(format!("not added: {err}")),
        },
        Command::DeleteGroup { name } => match adapter.delete_group(&name) {
            Ok(()) => {
                app.set_groups(adapter.groups());
                load_group_rows(adapter, app);
                app.set_status(format!("group `{name}` deleted"));
            }
            Err(err) => app.set_status(format!("not deleted: {err}")),
        },
        Command::LoadGroup { profile, name } => match adapter.load_group(&profile, &name) {
            Ok(rows) => app.set_group_rows(&name, rows),
            Err(err) => app.set_status(format!("cannot load the group `{name}`: {err}")),
        },
        Command::LoadGroupChoices { profile, name, key } => {
            let result = adapter.group_choices(&profile, &name, &key).await;
            match &result {
                Ok(options) => app.set_status(format!("{} choices", options.len())),
                Err(err) => app.set_status(format!("cannot fetch choices: {err}")),
            }
            app.set_group_choices(&name, &key, result);
        }
        Command::SaveGroup { name, values } => {
            match adapter.save_group(&name, &values) {
                Ok(()) => {
                    app.set_status(format!("group `{name}` saved"));
                    // Признак «содержимое сохранено» и строки перечитываются.
                    app.set_groups(adapter.groups());
                    let profile = app.current_name().unwrap_or_default();
                    if let Ok(rows) = adapter.load_group(&profile, &name) {
                        app.set_group_rows(&name, rows);
                    }
                }
                Err(err) => app.set_status(format!("not saved: {err}")),
            }
        }
    }
}

/// Загружает агентов профиля и группы (группы нужны галочкам агента). Статус не трогает:
/// его ставит вызвавший.
fn load_agents<A: ServiceAdapter>(
    adapter: &A,
    app: &mut App,
    profile: &str,
    agents: Result<Vec<crate::access::bindings::AgentEntry>, String>,
) {
    app.set_agents(profile, agents);
    app.set_groups(adapter.groups());
}

/// Читает содержимое выбранной группы; без групп — нечего читать.
fn load_group_rows<A: ServiceAdapter>(adapter: &A, app: &mut App) {
    let Some(name) = app.selected_group_name() else {
        return;
    };
    let profile = app.current_name().unwrap_or_default();
    match adapter.load_group(&profile, &name) {
        Ok(rows) => app.set_group_rows(&name, rows),
        Err(err) => app.set_status(format!("cannot load the group `{name}`: {err}")),
    }
}

/// Проверка настроек, одобрение прав (macOS), затем запись в `profiles.toml` (см.
/// [`approval::save_access`]).
fn save_config<A: ServiceAdapter>(
    adapter: &A,
    profile: &str,
    config: &ProfileConfig,
) -> Result<String, String> {
    config.validate()?;
    adapter.check_config(config)?;
    let saved = approval::save_access(adapter.bin(), profile, &config.access, |access| {
        let config = ProfileConfig {
            access: access.clone(),
            ..config.clone()
        };
        adapter.save_config(profile, &config)
    })?;
    let tail = if adapter.applies_live() {
        "the running server applies them on its next call"
    } else {
        "restart the MCP client to use them"
    };
    Ok(format!(
        "settings of `{profile}` saved{}: {}. {tail}",
        if saved.prompted {
            " and approved on this Mac"
        } else {
            ""
        },
        saved.access.summary()
    ))
}

/// Перечитывает профили, одобрения и регистрации.
pub fn reload<A: ServiceAdapter>(adapter: &A, app: &mut App) {
    let store = approval::platform_store(adapter.bin());
    let profiles = adapter.load_profiles();
    let cwd = std::env::current_dir().ok();
    let found = registrations::find(&ConfigPaths::discover(cwd.as_deref()), &adapter.identity());
    app.load(
        profiles,
        |profile, access| {
            approval::verify(store.as_deref(), profile, access).map_err(|err| err.to_string())
        },
        found,
    );
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use rmcp::model::{CallToolResult, JsonObject, Tool};

    use super::*;
    use crate::access::bindings::AgentEntry;
    use crate::access::registry::AgentRecord;
    use crate::settings::{ProfileConfig, SettingsSpec};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn agent_entry(key: &str, groups: &[&str]) -> AgentEntry {
        AgentEntry {
            key: key.into(),
            record: AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: true,
                first_seen: 1,
                last_seen: 1,
            },
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    fn group(name: &str, saved: bool, referenced: bool) -> GroupTab {
        GroupTab {
            name: name.into(),
            saved,
            referenced,
        }
    }

    /// Адаптер, который запоминает вызовы и держит заготовки агентов, групп и строк
    /// групп. Всё остальное — ошибки или пусто: execute проверяется здесь, клавиши — в
    /// тестах [`crate::tui::app`]. `deny_save` имитирует отказ владельца.
    struct RecordingAdapter {
        calls: RefCell<Vec<String>>,
        deny_save: Cell<bool>,
        deny_delete: Cell<bool>,
        agents: RefCell<Vec<AgentEntry>>,
        groups: RefCell<Vec<GroupTab>>,
        rows: RefCell<HashMap<String, Vec<GroupRow>>>,
    }

    impl Default for RecordingAdapter {
        fn default() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                deny_save: Cell::new(false),
                deny_delete: Cell::new(false),
                agents: RefCell::new(vec![
                    agent_entry("claude", &["default"]),
                    agent_entry("zed", &[]),
                ]),
                groups: RefCell::new(vec![
                    group("default", true, true),
                    group("news", false, false),
                ]),
                rows: RefCell::new(HashMap::new()),
            }
        }
    }

    impl RecordingAdapter {
        fn call(&self, call: String) {
            self.calls.borrow_mut().push(call);
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl ServiceAdapter for RecordingAdapter {
        fn bin(&self) -> &str {
            "x-mcp"
        }

        fn service_name(&self) -> &str {
            "X"
        }

        fn identity(&self) -> ServerIdentity<'_> {
            ServerIdentity {
                exe_stem: "x-mcp",
                default_profile: "default",
                profile_env: "X_MCP_PROFILE",
            }
        }

        // Один профиль с правами по умолчанию (только чтение): reload не читает одобрения
        // и не трогает Keychain.
        fn load_profiles(&self) -> Result<Vec<ProfileView>, String> {
            Ok(vec![ProfileView {
                name: "default".into(),
                config: ProfileConfig::default(),
                fields: Vec::new(),
            }])
        }

        fn settings(&self) -> SettingsSpec {
            SettingsSpec::default()
        }

        fn check_config(&self, _config: &ProfileConfig) -> Result<(), String> {
            Err("not supported".into())
        }

        fn save_config(&self, _profile: &str, _config: &ProfileConfig) -> Result<(), String> {
            Err("not supported".into())
        }

        async fn check_account(&self, _profile: &str) -> Result<Vec<Field>, String> {
            Err("not supported".into())
        }

        async fn tools(&self, _profile: &str) -> Result<Vec<Tool>, String> {
            Err("not supported".into())
        }

        async fn call_tool(
            &self,
            _profile: &str,
            _tool: &str,
            _arguments: JsonObject,
        ) -> Result<CallToolResult, String> {
            Err("not supported".into())
        }

        fn reregister(&self, _registration: &Registration) -> Result<String, String> {
            Err("not supported".into())
        }

        fn agents(&self, profile: &str) -> Result<Vec<AgentEntry>, String> {
            self.call(format!("agents {profile}"));
            Ok(self.agents.borrow().clone())
        }

        fn save_agent_groups(
            &self,
            profile: &str,
            agent: &str,
            groups: &[String],
        ) -> Result<(), String> {
            self.call(format!("save_agent_groups {profile} {agent} {groups:?}"));
            if self.deny_save.get() {
                return Err("the owner did not approve".into());
            }
            let mut agents = self.agents.borrow_mut();
            match agents.iter_mut().find(|entry| entry.key == agent) {
                Some(entry) => entry.groups = groups.to_vec(),
                None if !groups.is_empty() => {
                    let mut entry = agent_entry(agent, &[]);
                    entry.groups = groups.to_vec();
                    agents.push(entry);
                }
                None => {}
            }
            // Группа из связки появляется в реестре: признаки обновляются.
            for name in groups {
                if let Some(tab) = self
                    .groups
                    .borrow_mut()
                    .iter_mut()
                    .find(|tab| &tab.name == name)
                {
                    tab.referenced = true;
                    tab.saved = true;
                }
            }
            Ok(())
        }

        fn forget_agent(&self, key: &str) -> Result<bool, String> {
            self.call(format!("forget_agent {key}"));
            let before = self.agents.borrow().len();
            self.agents.borrow_mut().retain(|entry| entry.key != key);
            Ok(self.agents.borrow().len() != before)
        }

        fn groups(&self) -> Result<Vec<GroupTab>, String> {
            Ok(self.groups.borrow().clone())
        }

        fn add_group(&self, name: &str) -> Result<(), String> {
            self.call(format!("add_group {name}"));
            let exists = self.groups.borrow().iter().any(|tab| tab.name == name);
            if !exists {
                self.groups.borrow_mut().push(group(name, false, false));
            }
            Ok(())
        }

        fn delete_group(&self, name: &str) -> Result<(), String> {
            self.call(format!("delete_group {name}"));
            self.groups.borrow_mut().retain(|tab| tab.name != name);
            Ok(())
        }

        fn delete_profile(&self, name: &str) -> Result<String, String> {
            self.call(format!("delete_profile {name}"));
            if self.deny_delete.get() {
                return Err("denied".into());
            }
            Ok("; still registered: wiki".into())
        }

        fn load_group(&self, profile: &str, name: &str) -> Result<Vec<GroupRow>, String> {
            self.call(format!("load_group {profile} {name}"));
            Ok(self.rows.borrow().get(name).cloned().unwrap_or_else(|| {
                vec![GroupRow {
                    key: "level".into(),
                    value: "read".into(),
                    choices: vec!["read".into(), "write".into(), "destructive".into()],
                    multi: false,
                    dynamic: false,
                }]
            }))
        }

        fn save_group(&self, name: &str, values: &[(String, String)]) -> Result<(), String> {
            self.call(format!("save_group {name} {values:?}"));
            let rows = values
                .iter()
                .map(|(key, value)| GroupRow {
                    key: key.clone(),
                    multi: false,
                    dynamic: false,
                    value: value.clone(),
                    choices: if key == "level" {
                        vec!["read".into(), "write".into(), "destructive".into()]
                    } else {
                        Vec::new()
                    },
                })
                .collect();
            self.rows.borrow_mut().insert(name.to_owned(), rows);
            if let Some(tab) = self
                .groups
                .borrow_mut()
                .iter_mut()
                .find(|tab| tab.name == name)
            {
                tab.saved = true;
            }
            Ok(())
        }
    }

    fn app_with(adapter: &RecordingAdapter) -> App {
        let mut app = App::new(adapter.bin(), adapter.service_name(), adapter.settings());
        reload(adapter, &mut app);
        app
    }

    #[tokio::test]
    async fn agents_are_loaded_with_their_groups() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        execute(
            &adapter,
            &mut app,
            Command::LoadAgents {
                profile: "default".into(),
            },
        )
        .await;
        assert_eq!(adapter.calls(), ["agents default"]);
        let agents = app.agents.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].groups, ["default"]);
        // Группы загружены вместе со списком: они нужны галочкам.
        let groups = app.groups.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(groups[0].name, "default");
    }

    #[tokio::test]
    async fn saving_agent_groups_reloads_the_list() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        execute(
            &adapter,
            &mut app,
            Command::LoadAgents {
                profile: "default".into(),
            },
        )
        .await;
        app.handle_key(key(KeyCode::Char('4'))); // вкладка Agents
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Enter)); // галочки групп claude
        assert!(app.agent_groups.is_some());
        app.handle_key(key(KeyCode::Char('j')));
        app.handle_key(key(KeyCode::Char(' '))); // + news
        let command = app.handle_key(key(KeyCode::Char('s')));
        let Command::SaveAgentGroups { .. } = &command else {
            panic!("{command:?}");
        };
        execute(&adapter, &mut app, command).await;
        assert_eq!(
            adapter.calls(),
            [
                "agents default",
                "save_agent_groups default claude [\"default\", \"news\"]",
                "agents default",
            ]
        );
        // Список перечитан: у claude две группы, галочки закрыты.
        let agents = app.agents.as_ref().unwrap().as_ref().unwrap();
        let claude = agents.iter().find(|entry| entry.key == "claude").unwrap();
        assert_eq!(claude.groups, ["default", "news"]);
        assert!(app.agent_groups.is_none());
        assert!(app.status.contains("saved"), "{}", app.status);
    }

    #[tokio::test]
    async fn a_denied_save_keeps_the_previous_agents() {
        let adapter = RecordingAdapter::default();
        adapter.deny_save.set(true);
        let mut app = app_with(&adapter);
        execute(
            &adapter,
            &mut app,
            Command::SaveAgentGroups {
                profile: "default".into(),
                agent: "claude".into(),
                groups: vec!["news".into()],
            },
        )
        .await;
        // Отказ владельца: прежние связки действуют, список не перечитан.
        assert!(app.agents.is_none());
        assert!(app.status.contains("not saved"), "{}", app.status);
    }

    #[tokio::test]
    async fn forgetting_an_agent_reloads_the_list() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        execute(
            &adapter,
            &mut app,
            Command::LoadAgents {
                profile: "default".into(),
            },
        )
        .await;
        execute(
            &adapter,
            &mut app,
            Command::ForgetAgent { key: "zed".into() },
        )
        .await;
        assert!(adapter.calls().contains(&"forget_agent zed".into()));
        let agents = app.agents.as_ref().unwrap().as_ref().unwrap();
        assert!(agents.iter().all(|entry| entry.key != "zed"));
        assert!(app.status.contains("removed"), "{}", app.status);
    }

    #[tokio::test]
    async fn groups_are_loaded_and_rows_follow_the_selection() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        execute(&adapter, &mut app, Command::LoadGroups).await;
        let groups = app.groups.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(adapter.calls(), ["load_group default default"]);
        assert_eq!(app.group_rows.as_ref().unwrap()[0].key, "level");

        // Содержимое выбранной группы перечитывается по имени.
        execute(
            &adapter,
            &mut app,
            Command::LoadGroup {
                profile: "default".into(),
                name: "news".into(),
            },
        )
        .await;
        assert!(adapter.calls().contains(&"load_group default news".into()));
    }

    #[tokio::test]
    async fn adding_a_group_selects_it_and_reads_its_rows() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        execute(
            &adapter,
            &mut app,
            Command::AddGroup {
                name: "work".into(),
            },
        )
        .await;
        assert_eq!(
            adapter.calls(),
            ["add_group work", "load_group default work"]
        );
        assert_eq!(app.selected_group_name().as_deref(), Some("work"));
        assert_eq!(app.group_rows.as_ref().unwrap()[0].key, "level");
        assert!(app.status.contains("created"), "{}", app.status);

        execute(
            &adapter,
            &mut app,
            Command::DeleteGroup {
                name: "work".into(),
            },
        )
        .await;
        assert!(adapter.calls().contains(&"delete_group work".into()));
        assert_eq!(app.groups.as_ref().unwrap().as_ref().unwrap().len(), 2);
        assert!(app.status.contains("deleted"), "{}", app.status);
    }

    #[tokio::test]
    async fn deleting_a_profile_reports_the_note_and_the_failure() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        execute(
            &adapter,
            &mut app,
            Command::DeleteProfile {
                name: "default".into(),
            },
        )
        .await;
        assert_eq!(adapter.calls(), ["delete_profile default"]);
        assert!(app.status.contains("deleted"), "{}", app.status);
        // Регистрации, всё ещё указывающие на профиль, перечислены в статусе.
        assert!(app.status.contains("still registered"), "{}", app.status);

        // Сбой удаления: профиль остаётся, причина в статусе.
        adapter.deny_delete.set(true);
        execute(
            &adapter,
            &mut app,
            Command::DeleteProfile {
                name: "default".into(),
            },
        )
        .await;
        assert_eq!(adapter.calls().len(), 2);
        assert!(app.status.contains("not deleted"), "{}", app.status);
        assert!(app.status.contains("denied"), "{}", app.status);
    }

    #[tokio::test]
    async fn saving_the_group_reports_and_rereads_the_rows() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        execute(&adapter, &mut app, Command::LoadGroups).await;
        let values = vec![("level".to_owned(), "destructive".to_owned())];
        execute(
            &adapter,
            &mut app,
            Command::SaveGroup {
                name: "default".into(),
                values: values.clone(),
            },
        )
        .await;
        assert!(
            adapter
                .calls()
                .contains(&"save_group default [(\"level\", \"destructive\")]".into())
        );
        assert_eq!(app.group_rows.as_ref().unwrap()[0].value, "destructive");
        assert!(app.status.contains("saved"), "{}", app.status);
        // Признак «содержимое сохранено» обновлён перечитанным списком групп.
        let groups = app.groups.as_ref().unwrap().as_ref().unwrap();
        assert!(
            groups
                .iter()
                .find(|tab| tab.name == "default")
                .unwrap()
                .saved
        );
    }

    /// Регистрации читаются из настоящих конфигураций клиентов: заготовка адаптера — норма.
    #[test]
    fn reload_uses_the_adapter_profiles() {
        let adapter = RecordingAdapter::default();
        let mut app = app_with(&adapter);
        reload(&adapter, &mut app);
        assert_eq!(app.profiles.len(), 1);
        assert_eq!(app.profiles[0].view.name, "default");
        assert_eq!(app.tab, Tab::Overview);
    }
}
