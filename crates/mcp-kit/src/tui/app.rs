//! Состояние TUI и разбор клавиш. Без терминала и сети: проверяется тестами.

use std::collections::HashMap;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rmcp::model::{CallToolResult, JsonObject, Tool};

use super::editor::{self, Activated, Row};
use super::{Field, GroupRow, GroupTab, ProfileView};
use crate::access::bindings::AgentEntry;
use crate::access::{AccessLevel, ProfileAccess};
use crate::approval::Verified;
use crate::call::{self, CallError};
use crate::registrations::{self, Found, Registration};
use crate::settings::{ProfileConfig, SettingsSpec};

/// Вкладки правой панели.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Settings,
    Groups,
    Agents,
    Account,
    Tools,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Self::Overview,
        Self::Settings,
        Self::Groups,
        Self::Agents,
        Self::Account,
        Self::Tools,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Profile",
            Self::Settings => "Settings",
            Self::Groups => "Groups",
            Self::Agents => "Agents",
            Self::Account => "Account",
            Self::Tools => "Tools",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }
}

/// Какая панель принимает стрелки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Profiles,
    Details,
}

/// Что сделать после клавиши. Выполняет [`super::execute`].
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    None,
    Quit,
    Reload,
    SaveConfig {
        profile: String,
        config: ProfileConfig,
    },
    CheckAccount {
        profile: String,
    },
    LoadTools {
        profile: String,
    },
    CallTool {
        profile: String,
        tool: String,
        arguments: JsonObject,
    },
    Reregister {
        registration: Registration,
    },
    /// Переименовать профиль: `old` → `new` (настройки, ключ, одобрения, связки).
    RenameProfile {
        old: String,
        new: String,
    },
    /// Удалить профиль: одобренные права, секреты, запись `profiles.toml`.
    /// Регистрации клиентов не трогаются.
    DeleteProfile {
        name: String,
    },
    /// Агенты профиля для вкладки Agents (вместе с ними загружаются группы — они нужны
    /// галочкам).
    LoadAgents {
        profile: String,
    },
    /// Группы агента `agent` на профиле: у остальных агентов связки остаются как были,
    /// пустой набор снимает связку. Расширение прав просит подтверждение владельца.
    SaveAgentGroups {
        profile: String,
        agent: String,
        groups: Vec<String>,
    },
    /// Удаляет запись агента из списка (его доступ, если был, отзывается отдельно).
    ForgetAgent {
        key: String,
    },
    /// Группы для вкладки Groups, затем содержимое выбранной.
    LoadGroups,
    /// Создаёт группу в реестре.
    AddGroup {
        name: String,
    },
    /// Удаляет группу из реестра и её содержимое из хранилища.
    DeleteGroup {
        name: String,
    },
    /// Содержимое группы для вкладки Groups.
    LoadGroup {
        profile: String,
        name: String,
    },
    /// Сохраняет содержимое группы: пары «ключ — значение» из черновика строк.
    SaveGroup {
        name: String,
        values: Vec<(String, String)>,
    },
    /// Живые варианты строки группы: адаптер опрашивает источник в момент `Enter`
    /// (например, дерево страниц для `exclude paths`).
    LoadGroupChoices {
        profile: String,
        name: String,
        key: String,
    },
}

/// Текст строки состояния, пока команда выполняется.
pub fn busy_message(command: &Command) -> String {
    match command {
        Command::SaveConfig { .. } => {
            "saving… (raising access asks for Touch ID or your password)".into()
        }
        Command::CheckAccount { .. } => "checking the key in the account…".into(),
        Command::LoadTools { .. } => "starting the server to list tools…".into(),
        Command::CallTool { tool, .. } => format!("calling `{tool}`…"),
        Command::Reregister { .. } => "registering…".into(),
        Command::RenameProfile { .. } => "renaming the profile…".into(),
        Command::DeleteProfile { .. } => "deleting the profile…".into(),
        Command::LoadAgents { .. } => "loading the agents…".into(),
        Command::SaveAgentGroups { .. } => {
            "saving the agent groups… (new agents ask for Touch ID or your password)".into()
        }
        Command::ForgetAgent { .. } => "forgetting the agent…".into(),
        Command::LoadGroups => "loading the groups…".into(),
        Command::AddGroup { .. } => "adding the group…".into(),
        Command::DeleteGroup { .. } => "deleting the group…".into(),
        Command::LoadGroup { .. } => "loading the group…".into(),
        Command::LoadGroupChoices { key, .. } => format!("fetching the choices for `{key}`…"),
        Command::SaveGroup { .. } => "saving the group…".into(),
        Command::Reload => "reloading…".into(),
        Command::None | Command::Quit => String::new(),
    }
}

/// Строка ввода внизу экрана.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Значение настройки.
    Setting { row: Row, text: String },
    /// Новое имя профиля (`old` переименовывается).
    RenameProfile { old: String, text: String },
    /// Подтверждение удаления профиля: `y` удаляет, остальное отменяет.
    DeleteProfile { name: String },
    /// Аргументы инструмента: `name=value name:=JSON …`.
    ToolArgs { tool: String, text: String },
    /// Подтверждение вызова инструмента уровня удаления.
    ConfirmDestructive { tool: String, arguments: JsonObject },
    /// Имя новой группы (`n` на вкладке Groups).
    NewGroup { text: String },
    /// Значение строки группы без допустимых значений (`group` — чья строка, `key` —
    /// ключ строки).
    GroupValue {
        name: String,
        key: String,
        text: String,
    },
    /// Чеклист мультивыбора строки группы (`multi`): `options` — варианты,
    /// `checked` — отмечен ли вариант с тем же индексом, `cursor` — позиция.
    /// `Enter` записывает выбранные через запятую в значение строки.
    GroupChoices {
        name: String,
        key: String,
        options: Vec<String>,
        checked: Vec<bool>,
        cursor: usize,
    },
}

/// Профиль с проверкой одобрения.
#[derive(Debug, Clone)]
pub struct ProfileEntry {
    pub view: ProfileView,
    pub verified: Result<Verified, String>,
}

/// Галочки групп одного агента: все известные группы, курсор и что отмечено.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupsChecklist {
    /// Ключ агента, чьи группы отмечаются.
    pub agent: String,
    /// Имена всех известных групп (реестр плюс группы из связок).
    pub names: Vec<String>,
    /// Отмечена ли группа с тем же индексом.
    pub checked: Vec<bool>,
    pub cursor: usize,
}

impl GroupsChecklist {
    /// Галочки агента `agent`: отмечены его группы из `bound`; `all` — все известные
    /// группы.
    pub fn new(agent: &str, all: &[String], bound: &[String]) -> Self {
        Self {
            agent: agent.to_owned(),
            names: all.to_vec(),
            checked: all
                .iter()
                .map(|name| bound.iter().any(|bound| bound == name))
                .collect(),
            cursor: 0,
        }
    }

    pub fn move_cursor(&mut self, delta: isize) {
        self.cursor = self
            .cursor
            .saturating_add_signed(delta)
            .min(self.names.len().saturating_sub(1));
    }

    /// Отметить или снять отметку под курсором.
    pub fn toggle(&mut self) {
        if let Some(checked) = self.checked.get_mut(self.cursor) {
            *checked = !*checked;
        }
    }

    pub fn any_checked(&self) -> bool {
        self.checked.iter().any(|checked| *checked)
    }

    /// Отмеченные группы (в порядке списка).
    pub fn checked_names(&self) -> Vec<String> {
        self.names
            .iter()
            .zip(&self.checked)
            .filter(|(_, checked)| **checked)
            .map(|(name, _)| name.clone())
            .collect()
    }
}

/// Состояние TUI.
#[derive(Debug)]
pub struct App {
    pub bin: String,
    pub service: String,
    pub spec: SettingsSpec,
    pub profiles: Vec<ProfileEntry>,
    pub load_error: Option<String>,
    pub registrations: Found,
    pub selected: usize,
    pub tab: Tab,
    pub focus: Focus,
    /// Черновик настроек выбранного профиля (вкладка Settings).
    pub draft: Option<ProfileConfig>,
    pub row_selected: usize,
    pub registration_selected: usize,
    pub account: HashMap<String, Result<Vec<Field>, String>>,
    pub tools: HashMap<String, Result<Vec<Tool>, String>>,
    pub tool_selected: usize,
    /// Агенты вкладки Agents: записи реестра плюс связанные без записи, с их группами.
    /// `None` — ещё не загружены; `agents_profile` — какому профилю принадлежит список.
    pub agents: Option<Result<Vec<AgentEntry>, String>>,
    pub agents_profile: Option<String>,
    pub agent_selected: usize,
    /// Открытые галочки групп выбранного агента (`None` — закрыты).
    pub agent_groups: Option<GroupsChecklist>,
    /// Группы вкладки Groups: реестр плюс группы из связок. `None` — ещё не загружены.
    pub groups: Option<Result<Vec<GroupTab>, String>>,
    pub group_selected: usize,
    /// Содержимое выбранной группы (`None` — не загружено или группа сменилась).
    pub group_rows: Option<Vec<GroupRow>>,
    pub group_row_selected: usize,
    /// Результат вызова или схема инструмента поверх вкладки Tools.
    pub output: Option<(String, String)>,
    pub output_scroll: u16,
    pub input: Option<Input>,
    pub status: String,
}

impl App {
    pub fn new(bin: &str, service: &str, spec: SettingsSpec) -> Self {
        Self {
            bin: bin.to_owned(),
            service: service.to_owned(),
            spec,
            profiles: Vec::new(),
            load_error: None,
            registrations: Found::default(),
            selected: 0,
            tab: Tab::Overview,
            focus: Focus::Profiles,
            draft: None,
            row_selected: 0,
            registration_selected: 0,
            account: HashMap::new(),
            tools: HashMap::new(),
            tool_selected: 0,
            agents: None,
            agents_profile: None,
            agent_selected: 0,
            agent_groups: None,
            groups: None,
            group_selected: 0,
            group_rows: None,
            group_row_selected: 0,
            output: None,
            output_scroll: 0,
            input: None,
            status: Self::PROFILES_HINT.into(),
        }
    }

    /// Подсказка списка профилей: клавиши, которые работают на вкладке Profile
    /// при фокусе списка. Возвращается в строку состояния при выходе из деталей.
    pub const PROFILES_HINT: &str =
        "↑↓ profile · Tab tab · → details · R rename · D delete · q quit";

    /// Загружает профили. `verify` проверяет одобрение прав профиля.
    pub fn load(
        &mut self,
        profiles: Result<Vec<ProfileView>, String>,
        verify: impl Fn(&str, &ProfileAccess) -> Result<Verified, String>,
        registrations: Found,
    ) {
        let current = self.current().map(|entry| entry.view.name.clone());
        match profiles {
            Ok(views) => {
                self.load_error = None;
                self.profiles = views
                    .into_iter()
                    .map(|view| ProfileEntry {
                        verified: verify(&view.name, &view.config.access),
                        view,
                    })
                    .collect();
            }
            Err(err) => {
                self.load_error = Some(err);
                self.profiles.clear();
            }
        }
        self.registrations = registrations;
        self.selected = current
            .and_then(|name| self.profiles.iter().position(|p| p.view.name == name))
            .unwrap_or(0)
            .min(self.profiles.len().saturating_sub(1));
        self.draft = None;
        self.clamp();
    }

    pub fn set_status(&mut self, status: impl Into<String>) {
        self.status = status.into();
    }

    pub fn set_account(&mut self, profile: &str, result: Result<Vec<Field>, String>) {
        self.account.insert(profile.to_owned(), result);
    }

    pub fn set_tools(&mut self, profile: &str, result: Result<Vec<Tool>, String>) {
        self.tools.insert(profile.to_owned(), result);
        self.clamp();
    }

    /// Загружает список агентов профиля. Черновик галочек устаревает: список перечитан.
    pub fn set_agents(&mut self, profile: &str, agents: Result<Vec<AgentEntry>, String>) {
        self.agents = Some(agents);
        self.agents_profile = Some(profile.to_owned());
        self.agent_groups = None;
        self.clamp();
    }

    /// Загружает группы. Черновик строк устаревает: список групп перечитан.
    pub fn set_groups(&mut self, groups: Result<Vec<GroupTab>, String>) {
        self.groups = Some(groups);
        self.group_rows = None;
        self.clamp();
    }

    /// Содержимое группы `name`; записывается, только если группа всё ещё выбрана.
    pub fn set_group_rows(&mut self, name: &str, rows: Vec<GroupRow>) {
        if self.selected_group_name().as_deref() == Some(name) {
            self.group_rows = Some(rows);
            self.clamp();
        }
    }

    /// Открывает чеклист живых вариантов строки `key` группы `name`. Сохранённые
    /// значения, которых в живом списке уже нет, остаются видимыми: их можно снять.
    pub fn set_group_choices(
        &mut self,
        name: &str,
        key: &str,
        result: Result<Vec<String>, String>,
    ) {
        // Группа сменилась, пока варианты грузились: чужой чеклист не открываем.
        if self.selected_group_name().as_deref() != Some(name) {
            return;
        }
        let (row_key, row_value) = {
            let Some(rows) = &self.group_rows else {
                return;
            };
            let Some(row) = rows.iter().find(|row| row.key == key) else {
                return;
            };
            (row.key.clone(), row.value.clone())
        };
        let mut options = match result {
            Ok(options) => options,
            Err(err) => {
                self.status = format!("cannot fetch choices: {err}");
                return;
            }
        };
        for item in row_value
            .split(',')
            .map(str::trim)
            .filter(|i| !i.is_empty())
        {
            if !options.iter().any(|option| option == item) {
                options.push(item.to_owned());
            }
        }
        if options.is_empty() {
            self.status = format!("nothing to choose for `{row_key}`");
            return;
        }
        let selected: Vec<&str> = row_value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .collect();
        let checked: Vec<bool> = options
            .iter()
            .map(|choice| selected.contains(&choice.as_str()))
            .collect();
        self.status = "Space toggle · Enter apply · Esc discard".into();
        self.input = Some(Input::GroupChoices {
            name: name.to_owned(),
            key: row_key,
            options,
            checked,
            cursor: 0,
        });
    }

    fn agents_len(&self) -> usize {
        match &self.agents {
            Some(Ok(entries)) => entries.len(),
            _ => 0,
        }
    }

    fn group_len(&self) -> usize {
        match &self.groups {
            Some(Ok(groups)) => groups.len(),
            _ => 0,
        }
    }

    /// Выбранный агент.
    pub fn selected_agent(&self) -> Option<&AgentEntry> {
        match &self.agents {
            Some(Ok(entries)) => entries.get(self.agent_selected),
            _ => None,
        }
    }

    /// Выбранная группа.
    pub fn selected_group_name(&self) -> Option<String> {
        match &self.groups {
            Some(Ok(groups)) => groups.get(self.group_selected).map(|tab| tab.name.clone()),
            _ => None,
        }
    }

    /// Имена всех известных групп: для галочек агента.
    pub fn group_names(&self) -> Vec<String> {
        match &self.groups {
            Some(Ok(groups)) => groups.iter().map(|tab| tab.name.clone()).collect(),
            _ => Vec::new(),
        }
    }

    /// Позиция группы по имени (для выбора после создания).
    pub fn group_position(&self, name: &str) -> Option<usize> {
        match &self.groups {
            Some(Ok(groups)) => groups.iter().position(|tab| tab.name == name),
            _ => None,
        }
    }

    /// Открыты ли галочки групп на вкладке Agents.
    fn checklist_open(&self) -> bool {
        self.tab == Tab::Agents && self.agent_groups.is_some()
    }

    pub fn set_call_result(&mut self, tool: &str, result: Result<CallToolResult, String>) {
        let (title, text) = match result {
            Ok(result) if result.is_error == Some(true) => {
                (format!("{tool}: error"), call::format_result(&result))
            }
            Ok(result) => (tool.to_owned(), call::format_result(&result)),
            Err(err) => (format!("{tool}: failed"), err),
        };
        self.set_output(&title, text);
    }

    pub fn current(&self) -> Option<&ProfileEntry> {
        self.profiles.get(self.selected)
    }

    /// Имя выбранного профиля.
    pub fn current_name(&self) -> Option<String> {
        self.current().map(|entry| entry.view.name.clone())
    }

    /// Настройки на вкладке Settings: черновик, иначе настройки профиля.
    pub fn shown_config(&self) -> Option<ProfileConfig> {
        self.draft
            .clone()
            .or_else(|| self.current().map(|entry| entry.view.config.clone()))
    }

    /// Строки вкладки Settings.
    pub fn setting_rows(&self) -> Vec<Row> {
        self.shown_config()
            .map(|config| editor::rows(&self.spec, &config))
            .unwrap_or_default()
    }

    /// Регистрации выбранного профиля.
    pub fn profile_registrations(&self) -> Vec<&Registration> {
        let Some(name) = self.current().map(|entry| entry.view.name.as_str()) else {
            return Vec::new();
        };
        self.registrations
            .registrations
            .iter()
            .filter(|r| r.serve.profile == name)
            .collect()
    }

    /// Регистрации профиля с расхождениями.
    pub fn registration_findings(&self) -> Vec<(&Registration, Vec<registrations::Finding>)> {
        self.profile_registrations()
            .into_iter()
            .map(|r| (r, registrations::check(r)))
            .collect()
    }

    /// Строки вкладки Clients: регистрации профиля, затем записи с профилем, которого нет.
    /// Вторые показываются у любого профиля: своей вкладки у них нет.
    pub fn client_rows(&self) -> Vec<&Registration> {
        let mut rows = self.profile_registrations();
        rows.extend(
            self.registrations
                .registrations
                .iter()
                .filter(|r| !self.has_profile(&r.serve.profile)),
        );
        rows
    }

    pub fn has_profile(&self, name: &str) -> bool {
        self.profiles.iter().any(|entry| entry.view.name == name)
    }

    /// Показывает длинный ответ поверх вкладки.
    pub fn set_output(&mut self, title: &str, text: impl Into<String>) {
        self.status = format!("{title} · ↑↓ scroll · Esc close");
        self.output = Some((title.to_owned(), text.into()));
        self.output_scroll = 0;
    }

    pub fn current_tools(&self) -> Option<&Result<Vec<Tool>, String>> {
        self.current()
            .and_then(|entry| self.tools.get(&entry.view.name))
    }

    fn sorted_tools(&self) -> Vec<&Tool> {
        let mut tools: Vec<&Tool> = match self.current_tools() {
            Some(Ok(tools)) => tools.iter().collect(),
            _ => Vec::new(),
        };
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        tools
    }

    /// Инструменты по алфавиту (как в таблице вкладки Tools).
    pub fn tool_rows(&self) -> Vec<&Tool> {
        self.sorted_tools()
    }

    fn clamp(&mut self) {
        let rows = self.setting_rows().len();
        self.row_selected = self.row_selected.min(rows.saturating_sub(1));
        let regs = self.client_rows().len();
        self.registration_selected = self.registration_selected.min(regs.saturating_sub(1));
        let tools = self.sorted_tools().len();
        self.tool_selected = self.tool_selected.min(tools.saturating_sub(1));
        let agents = self.agents_len();
        self.agent_selected = self.agent_selected.min(agents.saturating_sub(1));
        let groups = self.group_len();
        self.group_selected = self.group_selected.min(groups.saturating_sub(1));
        let group_rows = self.group_rows.as_ref().map_or(0, Vec::len);
        self.group_row_selected = self.group_row_selected.min(group_rows.saturating_sub(1));
    }

    /// Обрабатывает клавишу.
    pub fn handle_key(&mut self, key: KeyEvent) -> Command {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Command::Quit;
        }
        if self.input.is_some() {
            return self.handle_input(key);
        }
        if self.output.is_some() {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => {
                    self.output = None;
                    self.status.clear();
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.output_scroll = self.output_scroll.saturating_add(1)
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.output_scroll = self.output_scroll.saturating_sub(1)
                }
                KeyCode::PageDown => self.output_scroll = self.output_scroll.saturating_add(20),
                KeyCode::PageUp => self.output_scroll = self.output_scroll.saturating_sub(20),
                _ => {}
            }
            return Command::None;
        }
        match key.code {
            KeyCode::Char('q') => return Command::Quit,
            // Esc и ← идут к профилям только с верхнего уровня вкладки: у галочек групп
            // агента они закрывают черновик.
            KeyCode::Esc if self.focus == Focus::Details => {
                if self.checklist_open() {
                    return self.handle_tab_key(key);
                }
                self.focus = Focus::Profiles;
            }
            KeyCode::Esc => return Command::Quit,
            KeyCode::Tab => return self.switch_tab((self.tab.index() + 1) % Tab::ALL.len()),
            KeyCode::BackTab => {
                return self.switch_tab((self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len());
            }
            KeyCode::Char(c @ '1'..='6') => {
                return self.switch_tab(usize::from(c as u8 - b'1'));
            }
            KeyCode::F(5) => return Command::Reload,
            KeyCode::Char('l') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Command::Reload;
            }
            KeyCode::Right | KeyCode::Enter if self.focus == Focus::Profiles => {
                self.focus = Focus::Details;
                return self.on_enter_tab();
            }
            KeyCode::Left => {
                if self.checklist_open() {
                    return self.handle_tab_key(key);
                }
                self.focus = Focus::Profiles;
                if self.tab == Tab::Overview {
                    // Вернулись в список профилей: возвращаем и его подсказку.
                    self.status = Self::PROFILES_HINT.into();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => return self.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => return self.move_selection(1),
            KeyCode::Char('R') if self.focus == Focus::Profiles => return self.open_rename(),
            // D занят на вкладке Groups (удаление группы): работает только на Overview.
            KeyCode::Char('D') | KeyCode::Delete
                if self.focus == Focus::Profiles && self.tab == Tab::Overview =>
            {
                return self.open_delete_profile();
            }
            _ => return self.handle_tab_key(key),
        }
        Command::None
    }

    fn switch_tab(&mut self, index: usize) -> Command {
        self.tab = Tab::ALL[index.min(Tab::ALL.len() - 1)];
        self.clamp();
        self.on_enter_tab()
    }

    /// Вкладка Tools загружает инструменты при первом открытии, Agents — агенты,
    /// Groups — группы.
    fn on_enter_tab(&mut self) -> Command {
        match (self.tab, self.current_name()) {
            (Tab::Tools, Some(profile)) if !self.tools.contains_key(&profile) => {
                Command::LoadTools { profile }
            }
            (Tab::Agents, Some(profile))
                if self.agents_profile.as_deref() != Some(profile.as_str()) =>
            {
                Command::LoadAgents { profile }
            }
            (Tab::Groups, _) if self.groups.is_none() => Command::LoadGroups,
            _ => Command::None,
        }
    }

    fn move_selection(&mut self, delta: isize) -> Command {
        let step = |value: usize, len: usize| -> usize {
            if len == 0 {
                return 0;
            }
            (value as isize + delta).clamp(0, len as isize - 1) as usize
        };
        match self.focus {
            Focus::Profiles => {
                let next = step(self.selected, self.profiles.len());
                if next != self.selected {
                    self.selected = next;
                    self.draft = None;
                    self.clamp();
                    // Агенты привязаны к профилю: список перечитывается со сменой профиля.
                    if self.tab == Tab::Agents {
                        self.agents = None;
                        self.agent_groups = None;
                        return self.on_enter_tab();
                    }
                }
            }
            Focus::Details => match self.tab {
                Tab::Settings => {
                    let len = self.setting_rows().len();
                    self.row_selected = step(self.row_selected, len);
                }
                Tab::Agents if self.agent_groups.is_some() => {
                    if let Some(checklist) = &mut self.agent_groups {
                        checklist.move_cursor(delta);
                    }
                }
                Tab::Agents => {
                    let len = self.agents_len();
                    self.agent_selected = step(self.agent_selected, len);
                }
                Tab::Groups => {
                    let len = self.group_rows.as_ref().map_or(0, Vec::len);
                    self.group_row_selected = step(self.group_row_selected, len);
                }
                Tab::Tools => {
                    let len = self.sorted_tools().len();
                    self.tool_selected = step(self.tool_selected, len);
                }
                Tab::Overview | Tab::Account => {}
            },
        }
        Command::None
    }

    fn handle_tab_key(&mut self, key: KeyEvent) -> Command {
        match self.tab {
            Tab::Settings => {
                let Some(profile) = self.current_name() else {
                    return Command::None;
                };
                return self.handle_settings_key(profile, key.code);
            }
            Tab::Agents => return self.handle_agents_key(key),
            Tab::Groups => return self.handle_groups_key(key),
            Tab::Overview => {}
            Tab::Account => {
                let Some(profile) = self.current_name() else {
                    return Command::None;
                };
                if key.code == KeyCode::Char('c') {
                    return Command::CheckAccount { profile };
                }
            }
            Tab::Tools => return self.handle_tools_key(key),
        }
        Command::None
    }

    fn handle_tools_key(&mut self, key: KeyEvent) -> Command {
        let Some(profile) = self.current_name() else {
            return Command::None;
        };
        match key.code {
            KeyCode::Char('c') => Command::LoadTools { profile },
            KeyCode::Enter => {
                if let Some(tool) = self.sorted_tools().get(self.tool_selected) {
                    let name = tool.name.to_string();
                    self.status = format!(
                        "arguments for `{name}`: name=value name:=JSON … · Enter call · Esc cancel"
                    );
                    self.input = Some(Input::ToolArgs {
                        tool: name,
                        text: String::new(),
                    });
                }
                Command::None
            }
            KeyCode::Char('?') => {
                if let Some(tool) = self.sorted_tools().get(self.tool_selected) {
                    let schema =
                        serde_json::to_string_pretty(&*tool.input_schema).unwrap_or_default();
                    let description = tool.description.as_deref().unwrap_or("").to_owned();
                    self.output = Some((
                        format!("{} ({})", tool.name, call::tool_access(tool)),
                        format!("{description}\n\n{schema}"),
                    ));
                    self.output_scroll = 0;
                }
                Command::None
            }
            _ => Command::None,
        }
    }

    /// Вкладка Agents: `Enter` или `Space` открывает галочки групп выбранного агента,
    /// `x` удаляет запись из списка, `g` перечитывает, `[`/`]` выбирают запись в блоке
    /// регистраций, `f` регистрирует её заново. При открытых галочках работают только
    /// клавиши галочек.
    fn handle_agents_key(&mut self, key: KeyEvent) -> Command {
        if self.agent_groups.is_some() {
            return self.handle_checklist_key(key);
        }
        match key.code {
            KeyCode::Char('g') => match self.current_name() {
                Some(profile) => Command::LoadAgents { profile },
                None => Command::None,
            },
            KeyCode::Char('x') | KeyCode::Delete => match self.selected_agent() {
                Some(entry) => Command::ForgetAgent {
                    key: entry.key.clone(),
                },
                None => {
                    self.status = "no agent selected".into();
                    Command::None
                }
            },
            KeyCode::Char('[') | KeyCode::Char(']') => {
                let delta = if key.code == KeyCode::Char('[') {
                    -1
                } else {
                    1
                };
                let len = self.client_rows().len();
                self.registration_selected = self
                    .registration_selected
                    .saturating_add_signed(delta)
                    .min(len.saturating_sub(1));
                Command::None
            }
            KeyCode::Char('f') => self.repair_registration(),
            KeyCode::Enter | KeyCode::Char(' ') => {
                self.open_checklist();
                Command::None
            }
            _ => Command::None,
        }
    }

    /// Ремонт выбранной записи в блоке регистраций: только `serve --profile <имя>`.
    fn repair_registration(&mut self) -> Command {
        let registration = self
            .client_rows()
            .get(self.registration_selected)
            .map(|r| (*r).clone());
        match registration {
            Some(registration) if registration.is_stdio_serve() => {
                Command::Reregister { registration }
            }
            Some(_) => {
                self.status = "not a stdio `serve` entry: change it by hand".into();
                Command::None
            }
            None => Command::None,
        }
    }

    /// Открывает галочки групп выбранного агента: все известные группы, отмечены те,
    /// что в его связке.
    fn open_checklist(&mut self) {
        let names = self.group_names();
        if names.is_empty() {
            self.status = "no groups yet: create one on the Groups tab (n)".into();
            return;
        }
        let Some(entry) = self.selected_agent().cloned() else {
            return;
        };
        self.agent_groups = Some(GroupsChecklist::new(&entry.key, &names, &entry.groups));
        self.status = "Space toggles · s save · Esc discard".into();
    }

    /// Галочки групп открытого агента: `↑↓` двигает курсор, `Space` отмечает, `s` (или
    /// `Enter`) сохраняет (расширение — одобрение владельца), `Esc` закрывает без
    /// сохранения.
    fn handle_checklist_key(&mut self, key: KeyEvent) -> Command {
        match key.code {
            KeyCode::Char('s') | KeyCode::Enter => self.save_checklist(),
            KeyCode::Esc | KeyCode::Left => {
                self.agent_groups = None;
                self.status = "changes discarded".into();
                Command::None
            }
            KeyCode::Char(' ') => {
                if let Some(checklist) = &mut self.agent_groups {
                    checklist.toggle();
                    self.status = if checklist.any_checked() {
                        "s to save (new agents ask for Touch ID or your password)".into()
                    } else {
                        "s to revoke all groups of this agent (no approval needed)".into()
                    };
                }
                Command::None
            }
            _ => Command::None,
        }
    }

    /// Связки: выбранный агент — по галочкам, остальные агенты — как были (их собирает
    /// адаптер из хранилища).
    fn save_checklist(&mut self) -> Command {
        let Some(checklist) = &self.agent_groups else {
            return Command::None;
        };
        let agent = checklist.agent.clone();
        let groups = checklist.checked_names();
        self.agent_groups = None;
        let Some(profile) = self.current_name() else {
            self.status = "no profile selected".into();
            return Command::None;
        };
        Command::SaveAgentGroups {
            profile,
            agent,
            groups,
        }
    }

    /// Вкладка Groups: `[`/`]` выбирают группу (строки перечитываются), `Enter` циклит
    /// допустимые значения строки или открывает ввод, `n` создаёт группу, `D` удаляет,
    /// `s` сохраняет содержимое.
    fn handle_groups_key(&mut self, key: KeyEvent) -> Command {
        match key.code {
            KeyCode::Char('[') | KeyCode::Char(']') => {
                let delta = if key.code == KeyCode::Char('[') {
                    -1
                } else {
                    1
                };
                let len = self.group_len();
                self.group_selected = self
                    .group_selected
                    .saturating_add_signed(delta)
                    .min(len.saturating_sub(1));
                // Строки другой группы: прочитать выбранные.
                self.group_rows = None;
                self.group_row_selected = 0;
                match self.selected_group_name() {
                    Some(name) => Command::LoadGroup {
                        profile: self.current_name().unwrap_or_default(),
                        name,
                    },
                    None => Command::None,
                }
            }
            KeyCode::Char('n') => {
                self.status = "new group: type the name, Enter accepts".into();
                self.input = Some(Input::NewGroup {
                    text: String::new(),
                });
                Command::None
            }
            KeyCode::Char('D') => match self.selected_group_name() {
                Some(name) => Command::DeleteGroup { name },
                None => {
                    self.status = "no group selected".into();
                    Command::None
                }
            },
            KeyCode::Char('s') => self.save_group_command(),
            KeyCode::Enter | KeyCode::Char(' ') => {
                let Some(rows) = &self.group_rows else {
                    return Command::None;
                };
                let Some(row) = rows.get(self.group_row_selected) else {
                    return Command::None;
                };
                let name = self.selected_group_name().unwrap_or_default();
                if row.dynamic {
                    // Живые варианты: адаптер опрашивает источник прямо сейчас.
                    return Command::LoadGroupChoices {
                        profile: self.current_name().unwrap_or_default(),
                        name,
                        key: row.key.clone(),
                    };
                }
                if row.multi {
                    // Чеклист мультивыбора по допустимым значениям строки.
                    if row.choices.is_empty() {
                        self.status = format!("nothing to choose for `{}`", row.key);
                        return Command::None;
                    }
                    let selected: Vec<&str> = row
                        .value
                        .split(',')
                        .map(str::trim)
                        .filter(|item| !item.is_empty())
                        .collect();
                    let checked: Vec<bool> = row
                        .choices
                        .iter()
                        .map(|choice| selected.contains(&choice.as_str()))
                        .collect();
                    self.status = "Space toggle · Enter apply · Esc discard".into();
                    self.input = Some(Input::GroupChoices {
                        name,
                        key: row.key.clone(),
                        options: row.choices.clone(),
                        checked,
                        cursor: 0,
                    });
                    return Command::None;
                }
                if row.choices.is_empty() {
                    // Текстовый ввод: текущее значение — начальный текст.
                    self.status = "Enter apply · Esc cancel".into();
                    self.input = Some(Input::GroupValue {
                        name,
                        key: row.key.clone(),
                        text: row.value.clone(),
                    });
                    return Command::None;
                }
                self.cycle_group_row();
                Command::None
            }
            _ => Command::None,
        }
    }

    /// Циклит значение строки с допустимыми значениями: текущее → следующее.
    fn cycle_group_row(&mut self) {
        let Some(rows) = &mut self.group_rows else {
            return;
        };
        let Some(row) = rows.get_mut(self.group_row_selected) else {
            return;
        };
        if row.choices.is_empty() {
            return;
        }
        let index = row
            .choices
            .iter()
            .position(|choice| choice == &row.value)
            .map_or(0, |index| (index + 1) % row.choices.len());
        row.value = row.choices[index].clone();
        self.status = "unsaved changes · s save".into();
    }

    /// Записывает значение строки группы в черновик (после ввода текста).
    fn set_group_value(&mut self, key: &str, value: String) {
        let Some(rows) = &mut self.group_rows else {
            return;
        };
        if let Some(row) = rows.iter_mut().find(|row| row.key == key) {
            row.value = value;
            self.status = "unsaved changes · s save".into();
        }
    }

    /// Сохранить содержимое выбранной группы: пары «ключ — значение» черновика строк.
    fn save_group_command(&mut self) -> Command {
        let Some(name) = self.selected_group_name() else {
            self.status = "no group selected".into();
            return Command::None;
        };
        let Some(rows) = &self.group_rows else {
            self.status = "the group is not loaded".into();
            return Command::None;
        };
        Command::SaveGroup {
            name,
            values: rows
                .iter()
                .map(|row| (row.key.clone(), row.value.clone()))
                .collect(),
        }
    }

    fn handle_settings_key(&mut self, profile: String, code: KeyCode) -> Command {
        let Some(mut config) = self.shown_config() else {
            return Command::None;
        };
        let row = self.setting_rows().get(self.row_selected).copied();
        match (code, row) {
            (KeyCode::Char('r'), _) => config.access.level = AccessLevel::Read,
            (KeyCode::Char('w'), _) => config.access.level = AccessLevel::Write,
            (KeyCode::Char('d'), _) => config.access.level = AccessLevel::Destructive,
            (KeyCode::Char('*'), _) => editor::all_toolsets(&mut config),
            (KeyCode::Char('0'), _) => config.toolsets.clear(),
            (KeyCode::Char('a'), _) => {
                self.edit_setting(Row::AddPath, String::new());
                return Command::None;
            }
            (KeyCode::Char('t'), _) => {
                self.edit_setting(Row::AddToolsFile, String::new());
                return Command::None;
            }
            (KeyCode::Char('x') | KeyCode::Delete, Some(row)) => {
                if !editor::clear(&self.spec, &mut config, row) {
                    return Command::None;
                }
            }
            (KeyCode::Enter | KeyCode::Char(' '), Some(row)) if self.focus == Focus::Details => {
                match editor::activate(&self.spec, &mut config, row) {
                    Activated::Changed => {}
                    Activated::Edit(text) => {
                        self.edit_setting(row, text);
                        return Command::None;
                    }
                    Activated::Nothing => return Command::None,
                }
            }
            (KeyCode::Char('u'), _) => {
                self.draft = None;
                self.status = "changes discarded".into();
                self.clamp();
                return Command::None;
            }
            // Сохранить можно и без изменений: так отзывают одобренное сверх профиля.
            (KeyCode::Char('s'), _) => return Command::SaveConfig { profile, config },
            _ => return Command::None,
        }
        self.set_draft(config);
        Command::None
    }

    fn set_draft(&mut self, config: ProfileConfig) {
        self.draft = Some(config);
        self.status = "unsaved changes · s save · u discard".into();
        self.clamp();
    }

    fn edit_setting(&mut self, row: Row, text: String) {
        self.status = "Enter apply · Esc cancel".into();
        self.input = Some(Input::Setting { row, text });
    }

    fn submit_setting(&mut self, row: Row, text: String) {
        let Some(mut config) = self.shown_config() else {
            return;
        };
        match editor::submit(&self.spec, &mut config, row, &text) {
            Ok(()) => self.set_draft(config),
            Err(err) => self.status = err,
        }
    }

    /// `R` в списке профилей: ввод нового имени выбранного профиля.
    fn open_rename(&mut self) -> Command {
        let Some(old) = self.current_name() else {
            self.status = "no profile to rename".into();
            return Command::None;
        };
        self.status = format!("R renames `{old}`: type the new name, Enter accepts");
        self.input = Some(Input::RenameProfile {
            old,
            text: String::new(),
        });
        Command::None
    }

    /// `D` в списке профилей: подтверждение удаления выбранного профиля.
    fn open_delete_profile(&mut self) -> Command {
        let Some(name) = self.current_name() else {
            self.status = "no profile to delete".into();
            return Command::None;
        };
        self.status = format!("D deletes `{name}` with its rights and secrets: y confirms");
        self.input = Some(Input::DeleteProfile { name });
        Command::None
    }

    fn handle_input(&mut self, key: KeyEvent) -> Command {
        let Some(input) = self.input.take() else {
            return Command::None;
        };
        match input {
            Input::RenameProfile { old, mut text } => match key.code {
                KeyCode::Esc => {
                    self.status.clear();
                }
                KeyCode::Enter => {
                    let new = text.trim().to_owned();
                    if new.is_empty() {
                        self.status = "the new name is empty: not renamed".into();
                    } else if new == old {
                        self.status = "the name did not change: not renamed".into();
                    } else {
                        return Command::RenameProfile { old, new };
                    }
                }
                KeyCode::Backspace => {
                    text.pop();
                    self.input = Some(Input::RenameProfile { old, text });
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.input = Some(Input::RenameProfile { old, text });
                }
                _ => self.input = Some(Input::RenameProfile { old, text }),
            },
            Input::ConfirmDestructive { tool, arguments } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    return self.call_command(tool, arguments);
                }
                _ => self.status = format!("`{tool}` not called"),
            },
            Input::DeleteProfile { name } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => return Command::DeleteProfile { name },
                _ => self.status = format!("`{name}` not deleted"),
            },
            Input::Setting { row, mut text } => match key.code {
                KeyCode::Esc => self.status.clear(),
                KeyCode::Enter => self.submit_setting(row, text),
                KeyCode::Backspace => {
                    text.pop();
                    self.input = Some(Input::Setting { row, text });
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.input = Some(Input::Setting { row, text });
                }
                _ => self.input = Some(Input::Setting { row, text }),
            },
            Input::ToolArgs { tool, mut text } => match key.code {
                KeyCode::Esc => self.status.clear(),
                KeyCode::Enter => return self.submit_tool_args(tool, &text),
                KeyCode::Backspace => {
                    text.pop();
                    self.input = Some(Input::ToolArgs { tool, text });
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.input = Some(Input::ToolArgs { tool, text });
                }
                _ => self.input = Some(Input::ToolArgs { tool, text }),
            },
            Input::NewGroup { mut text } => match key.code {
                KeyCode::Esc => self.status.clear(),
                KeyCode::Enter => {
                    let name = text.trim().to_owned();
                    if name.is_empty() {
                        self.status = "the group name is empty: not added".into();
                    } else {
                        return Command::AddGroup { name };
                    }
                }
                KeyCode::Backspace => {
                    text.pop();
                    self.input = Some(Input::NewGroup { text });
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.input = Some(Input::NewGroup { text });
                }
                _ => self.input = Some(Input::NewGroup { text }),
            },
            Input::GroupValue {
                name,
                key: row_key,
                mut text,
            } => match key.code {
                KeyCode::Esc => self.status.clear(),
                KeyCode::Enter => {
                    let value = text.trim().to_owned();
                    self.set_group_value(&row_key, value);
                }
                KeyCode::Backspace => {
                    text.pop();
                    self.input = Some(Input::GroupValue {
                        name,
                        key: row_key,
                        text,
                    });
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.input = Some(Input::GroupValue {
                        name,
                        key: row_key,
                        text,
                    });
                }
                _ => {
                    self.input = Some(Input::GroupValue {
                        name,
                        key: row_key,
                        text,
                    })
                }
            },
            Input::GroupChoices {
                name,
                key: row_key,
                options,
                mut checked,
                mut cursor,
            } => match key.code {
                KeyCode::Esc | KeyCode::Left => self.status = "changes discarded".into(),
                KeyCode::Char(' ') => {
                    if let Some(flag) = checked.get_mut(cursor) {
                        *flag = !*flag;
                    }
                    self.status = "Space toggle · Enter apply · Esc discard".into();
                    self.input = Some(Input::GroupChoices {
                        name,
                        key: row_key,
                        options,
                        checked,
                        cursor,
                    });
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    cursor = cursor.saturating_sub(1);
                    self.status = "Space toggle · Enter apply · Esc discard".into();
                    self.input = Some(Input::GroupChoices {
                        name,
                        key: row_key,
                        options,
                        checked,
                        cursor,
                    });
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if cursor + 1 < checked.len() {
                        cursor += 1;
                    }
                    self.status = "Space toggle · Enter apply · Esc discard".into();
                    self.input = Some(Input::GroupChoices {
                        name,
                        key: row_key,
                        options,
                        checked,
                        cursor,
                    });
                }
                KeyCode::Enter => {
                    let value = options
                        .iter()
                        .zip(&checked)
                        .filter(|(_, picked)| **picked)
                        .map(|(option, _)| option.clone())
                        .collect::<Vec<_>>()
                        .join(",");
                    // Записывает в черновик и ставит «unsaved changes · s save».
                    self.set_group_value(&row_key, value);
                }
                _ => {
                    self.input = Some(Input::GroupChoices {
                        name,
                        key: row_key,
                        options,
                        checked,
                        cursor,
                    })
                }
            },
        }
        Command::None
    }

    fn submit_tool_args(&mut self, tool_name: String, text: &str) -> Command {
        let Some(tool) = self
            .sorted_tools()
            .into_iter()
            .find(|tool| tool.name == tool_name)
            .cloned()
        else {
            return Command::None;
        };
        let params = match split_args(text) {
            Ok(params) => params,
            Err(err) => {
                self.status = err;
                return Command::None;
            }
        };
        let arguments = match call::parse_params(JsonObject::new(), &params, &tool.input_schema) {
            Ok(arguments) => arguments,
            Err(CallError::Usage(err)) | Err(CallError::UnknownTool { name: err, .. }) => {
                self.status = err;
                return Command::None;
            }
            Err(err) => {
                self.status = err.to_string();
                return Command::None;
            }
        };
        if call::tool_access(&tool) == AccessLevel::Destructive {
            self.status = format!("`{tool_name}` is destructive. Call it? y/N");
            self.input = Some(Input::ConfirmDestructive {
                tool: tool_name,
                arguments,
            });
            return Command::None;
        }
        self.call_command(tool_name, arguments)
    }

    fn call_command(&mut self, tool: String, arguments: JsonObject) -> Command {
        match self.current_name() {
            Some(profile) => Command::CallTool {
                profile,
                tool,
                arguments,
            },
            None => Command::None,
        }
    }
}

/// Делит строку аргументов по пробелам с учётом кавычек: `id="a b" body:='{"x": 1}'`.
pub fn split_args(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in text.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => current.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            (None, c) => {
                current.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in the arguments".into());
    }
    if started {
        out.push(current);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rmcp::model::ToolAnnotations;
    use serde_json::json;

    use super::*;
    use crate::access::ProfileAccess;
    use crate::approval::ApprovalState;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn view(name: &str, level: AccessLevel) -> ProfileView {
        ProfileView {
            name: name.into(),
            config: ProfileConfig {
                access: ProfileAccess::new(level, vec![]),
                ..Default::default()
            },
            fields: vec![Field::new("Key", "stored")],
        }
    }

    fn app() -> App {
        let mut app = App::new("x-mcp", "X", editor::tests::spec());
        app.load(
            Ok(vec![
                view("default", AccessLevel::Read),
                view("work", AccessLevel::Write),
            ]),
            |_, access| {
                Ok(Verified {
                    configured: access.clone(),
                    effective: access.clone(),
                    state: ApprovalState::NotRequired,
                })
            },
            Found::default(),
        );
        app
    }

    fn tool(name: &str, destructive: bool) -> Tool {
        let schema = match json!({"type": "object", "properties": {"limit": {"type": "integer"}}}) {
            serde_json::Value::Object(map) => Arc::new(map),
            _ => unreachable!(),
        };
        Tool::new(name.to_owned(), "desc", schema).with_annotations(
            ToolAnnotations::new()
                .read_only(!destructive)
                .destructive(destructive),
        )
    }

    #[test]
    fn edits_and_saves_settings() {
        let mut app = app();
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.current().unwrap().view.name, "work");
        app.handle_key(key(KeyCode::Char('2')));
        assert_eq!(app.tab, Tab::Settings);
        app.handle_key(key(KeyCode::Char('d')));
        app.handle_key(key(KeyCode::Char('a')));
        // Абсолютный путь этой платформы: в Windows путь без буквы диска относительный.
        let data = if cfg!(windows) { r"C:\data" } else { "/data" };
        for c in data.chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        let command = app.handle_key(key(KeyCode::Char('s')));
        assert_eq!(
            command,
            Command::SaveConfig {
                profile: "work".into(),
                config: ProfileConfig {
                    access: ProfileAccess::new(AccessLevel::Destructive, vec![data.into()]),
                    ..Default::default()
                },
            }
        );
    }

    #[test]
    fn rows_are_edited_with_enter_space_and_x() {
        let mut app = app();
        app.handle_key(key(KeyCode::Char('2')));
        app.handle_key(key(KeyCode::Right));
        let select = |app: &mut App, row: Row| {
            app.row_selected = app.setting_rows().iter().position(|r| *r == row).unwrap();
        };
        // Переключатели.
        select(&mut app, Row::Dynamic);
        app.handle_key(key(KeyCode::Char(' ')));
        assert!(app.draft.as_ref().unwrap().dynamic_toolsets);
        select(&mut app, Row::Toolset(1));
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.draft.as_ref().unwrap().toolsets, ["builds"]);
        app.handle_key(key(KeyCode::Char('*')));
        assert_eq!(app.draft.as_ref().unwrap().toolsets, ["all"]);
        app.handle_key(key(KeyCode::Char('0')));
        assert!(app.draft.as_ref().unwrap().toolsets.is_empty());
        // Значение: ввод, правка и сброс.
        select(&mut app, Row::Timeout);
        app.handle_key(key(KeyCode::Enter));
        for code in ['1', '5'].map(KeyCode::Char) {
            app.handle_key(key(code));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.draft.as_ref().unwrap().limits.timeout, Some(15));
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Backspace));
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.draft.as_ref().unwrap().limits.timeout, Some(1));
        app.handle_key(key(KeyCode::Char('x')));
        assert_eq!(app.draft.as_ref().unwrap().limits.timeout, None);
        app.handle_key(key(KeyCode::Char('u')));
        assert!(app.draft.is_none());
    }

    #[test]
    fn unchanged_settings_can_be_saved_to_revoke_the_rest() {
        let mut app = app();
        app.handle_key(key(KeyCode::Char('2')));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('s'))),
            Command::SaveConfig { config, .. } if config == ProfileConfig::default()
        ));
    }

    #[test]
    fn relative_paths_are_refused() {
        let mut app = app();
        app.handle_key(key(KeyCode::Char('2')));
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Char('x')));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.draft.is_none());
        assert!(app.status.contains("not an absolute path"));
    }

    #[test]
    fn switching_profiles_drops_the_draft() {
        let mut app = app();
        app.handle_key(key(KeyCode::Char('2')));
        app.handle_key(key(KeyCode::Char('w')));
        assert!(app.draft.is_some());
        app.handle_key(key(KeyCode::Down));
        assert!(app.draft.is_none());
    }

    #[test]
    fn tools_tab_loads_tools_once_and_calls_with_confirmation() {
        let mut app = app();
        assert_eq!(
            app.handle_key(key(KeyCode::Char('6'))),
            Command::LoadTools {
                profile: "default".into()
            }
        );
        app.set_tools(
            "default",
            Ok(vec![tool("read_it", false), tool("drop_it", true)]),
        );
        assert_eq!(app.handle_key(key(KeyCode::Char('6'))), Command::None);

        app.handle_key(key(KeyCode::Right));
        // По алфавиту: drop_it, read_it.
        app.handle_key(key(KeyCode::Enter));
        for c in "limit=3".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        assert_eq!(app.handle_key(key(KeyCode::Enter)), Command::None);
        assert!(matches!(app.input, Some(Input::ConfirmDestructive { .. })));
        let command = app.handle_key(key(KeyCode::Char('y')));
        let Command::CallTool {
            tool, arguments, ..
        } = command
        else {
            panic!("{command:?}");
        };
        assert_eq!(tool, "drop_it");
        assert_eq!(arguments.get("limit"), Some(&json!(3)));

        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Enter));
        let command = app.handle_key(key(KeyCode::Enter));
        assert!(matches!(command, Command::CallTool { tool, .. } if tool == "read_it"));
    }

    #[test]
    fn r_renames_the_selected_profile_through_the_input() {
        let mut app = app();
        app.handle_key(key(KeyCode::Right)); // фокус на список профилей уже; Details?
        // R работает в списке профилей: вернёмся из Details.
        app.focus = Focus::Profiles;
        assert_eq!(app.handle_key(key(KeyCode::Char('R'))), Command::None);
        assert!(
            matches!(app.input, Some(Input::RenameProfile { ref old, .. }) if old == "default")
        );
        for c in "renamed".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        let command = app.handle_key(key(KeyCode::Enter));
        assert!(
            matches!(command, Command::RenameProfile { ref old, ref new }
                if old == "default" && new == "renamed"),
            "{command:?}"
        );
        // Esc и пустое имя не переименовывают.
        app.handle_key(key(KeyCode::Char('R')));
        assert_eq!(app.handle_key(key(KeyCode::Esc)), Command::None);
        assert!(app.input.is_none());
        app.handle_key(key(KeyCode::Char('R')));
        assert_eq!(app.handle_key(key(KeyCode::Enter)), Command::None);
        assert!(app.status.contains("empty"), "{}", app.status);
        // Тот же профиль — тоже нет.
        app.handle_key(key(KeyCode::Char('R')));
        for c in "default".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        assert_eq!(app.handle_key(key(KeyCode::Enter)), Command::None);
        assert!(app.status.contains("did not change"), "{}", app.status);
    }

    #[test]
    fn d_deletes_the_selected_profile_after_confirmation() {
        let mut app = app();
        app.focus = Focus::Profiles;
        assert_eq!(app.handle_key(key(KeyCode::Char('D'))), Command::None);
        assert!(matches!(app.input, Some(Input::DeleteProfile { ref name }) if name == "default"));
        // Любая клавиша, кроме y, отменяет.
        assert_eq!(app.handle_key(key(KeyCode::Char('n'))), Command::None);
        assert!(app.input.is_none());
        assert!(app.status.contains("not deleted"), "{}", app.status);
        // y подтверждает.
        app.handle_key(key(KeyCode::Char('D')));
        let command = app.handle_key(key(KeyCode::Char('y')));
        assert!(
            matches!(command, Command::DeleteProfile { ref name } if name == "default"),
            "{command:?}"
        );
        // Delete — тот же путь подтверждения.
        app.handle_key(key(KeyCode::Delete));
        assert!(matches!(app.input, Some(Input::DeleteProfile { .. })));
        assert_eq!(app.handle_key(key(KeyCode::Esc)), Command::None);
        assert!(app.input.is_none());
        // Без профилей удалять нечего.
        app.profiles = Vec::new();
        assert_eq!(app.handle_key(key(KeyCode::Char('D'))), Command::None);
        assert!(
            app.status.contains("no profile to delete"),
            "{}",
            app.status
        );
        assert!(app.input.is_none());
    }

    #[test]
    fn the_profiles_hint_lists_rename_delete_and_returns_from_details() {
        let mut app = app();
        assert!(app.status.contains("R rename · D delete"), "{}", app.status);
        // Возврат из деталей в список профилей возвращает и подсказку.
        app.focus = Focus::Details;
        app.status = "saved".into();
        app.handle_key(key(KeyCode::Left));
        assert_eq!(app.status, App::PROFILES_HINT);
    }

    #[test]
    fn only_stdio_entries_are_registered_again() {
        let entry = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            Registration {
                serve: registrations::parse_serve(&args, None, "default"),
                client: registrations::Client::ClaudeCode,
                scope: registrations::Scope::User,
                name: "x".into(),
                command: "/bin/x-mcp".into(),
                env_names: Vec::new(),
                enabled: true,
                args,
            }
        };
        let mut app = app();
        app.registrations.registrations = vec![
            // Профиля нет в profiles.toml: запись видна после записей выбранного профиля.
            entry(&["serve", "--profile", "gone", "--allow-write"]),
            entry(&["serve", "--http"]),
        ];
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.profile_registrations().len(), 1);
        assert_eq!(app.client_rows().len(), 2);
        assert_eq!(app.handle_key(key(KeyCode::Char('f'))), Command::None);
        assert!(app.status.contains("by hand"));
        // `[`/`]` выбирают запись в блоке регистраций под списком агентов.
        app.handle_key(key(KeyCode::Char(']')));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char('f'))),
            Command::Reregister { registration } if registration.serve.profile == "gone"
        ));
    }

    fn agent_entry(key: &str, groups: &[&str]) -> AgentEntry {
        AgentEntry {
            key: key.into(),
            record: crate::access::registry::AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: !key.starts_with("unknown-"),
                first_seen: 1,
                last_seen: 1,
            },
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    fn group_tab(name: &str) -> GroupTab {
        GroupTab {
            name: name.into(),
            saved: true,
            referenced: false,
        }
    }

    fn agents_app() -> App {
        let mut app = app();
        app.set_agents(
            "default",
            Ok(vec![
                agent_entry("claude", &["default"]),
                agent_entry("zed", &[]),
            ]),
        );
        app.set_groups(Ok(vec![group_tab("default"), group_tab("news")]));
        app
    }

    #[test]
    fn agents_open_on_the_tab_and_the_checklist_marks_bound_groups() {
        let mut app = app();
        // Вкладка открылась — агенты и группы загружаются.
        assert_eq!(
            app.handle_key(key(KeyCode::Char('4'))),
            Command::LoadAgents {
                profile: "default".into()
            }
        );
        app.set_agents(
            "default",
            Ok(vec![
                agent_entry("claude", &["default"]),
                agent_entry("zed", &[]),
            ]),
        );
        app.set_groups(Ok(vec![group_tab("default"), group_tab("news")]));
        // Смена профиля перечитывает список.
        app.handle_key(key(KeyCode::Right)); // фокус Details
        app.focus = Focus::Profiles;
        assert_eq!(
            app.handle_key(key(KeyCode::Down)),
            Command::LoadAgents {
                profile: "work".into()
            }
        );
        // Список `work` доставил адаптер.
        app.set_agents("work", Ok(vec![agent_entry("claude", &["default"])]));
        app.focus = Focus::Details;
        // Галочки выбранного агента: отмечены его группы.
        app.handle_key(key(KeyCode::Enter));
        let checklist = app.agent_groups.as_ref().unwrap();
        assert_eq!(checklist.agent, "claude");
        assert_eq!(checklist.checked_names(), ["default"]);
        assert_eq!(checklist.cursor, 0);
        // Курсор двигается, Space меняет черновик.
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.agent_groups.as_ref().unwrap().cursor, 1);
        app.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(
            app.agent_groups.as_ref().unwrap().checked_names(),
            ["default", "news"]
        );
        assert!(app.status.contains("s to save"), "{}", app.status);
        // Сохранение: команда с отмеченными группами, черновик закрыт.
        let command = app.handle_key(key(KeyCode::Char('s')));
        assert_eq!(
            command,
            Command::SaveAgentGroups {
                profile: "work".into(),
                agent: "claude".into(),
                groups: vec!["default".into(), "news".into()],
            }
        );
        assert!(app.agent_groups.is_none());
    }

    #[test]
    fn empty_checklist_revokes_and_esc_discards() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Right));
        // Второй агент без групп: Space отмечает первую группу, повтор снимает.
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Enter));
        let checklist = app.agent_groups.as_ref().unwrap();
        assert_eq!(checklist.agent, "zed");
        assert!(checklist.checked_names().is_empty());
        app.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(
            app.agent_groups.as_ref().unwrap().checked_names(),
            ["default"]
        );
        assert!(app.status.contains("s to save"), "{}", app.status);
        app.handle_key(key(KeyCode::Char(' ')));
        assert!(app.status.contains("revoke all"), "{}", app.status);
        let command = app.handle_key(key(KeyCode::Char('s')));
        assert_eq!(
            command,
            Command::SaveAgentGroups {
                profile: "default".into(),
                agent: "zed".into(),
                groups: Vec::new(),
            }
        );
        // Esc закрывает галочки, не выходя к профилям.
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char(' ')));
        app.handle_key(key(KeyCode::Esc));
        assert!(app.agent_groups.is_none());
        assert_eq!(app.focus, Focus::Details);
    }

    #[test]
    fn without_groups_the_checklist_does_not_open() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Right));
        app.set_groups(Ok(vec![]));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.agent_groups.is_none());
        assert!(app.status.contains("no groups yet"), "{}", app.status);
    }

    #[test]
    fn x_forgets_and_g_reloads_agents() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Right));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('x'))),
            Command::ForgetAgent {
                key: "claude".into(),
            }
        );
        app.handle_key(key(KeyCode::Down));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('x'))),
            Command::ForgetAgent { key: "zed".into() }
        );
        assert_eq!(
            app.handle_key(key(KeyCode::Char('g'))),
            Command::LoadAgents {
                profile: "default".into()
            }
        );
    }

    #[test]
    fn agent_selection_and_group_bars_are_clamped() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.agent_selected, 1);
        app.set_agents("default", Ok(vec![]));
        assert_eq!(app.agent_selected, 0);
        // Список групп короче выбора: выбор поджимается.
        app.group_selected = 5;
        app.set_groups(Ok(vec![group_tab("default")]));
        assert_eq!(app.group_selected, 0);
        // Строки группы поджимаются при перечитывании.
        app.group_row_selected = 9;
        app.set_group_rows(
            "default",
            vec![GroupRow {
                key: "level".into(),
                value: "read".into(),
                choices: vec!["read".into(), "write".into(), "destructive".into()],
                multi: false,
                dynamic: false,
            }],
        );
        assert_eq!(app.group_row_selected, 0);
        // Строки другой группы не попадают в выбранную.
        app.set_group_rows(
            "news",
            vec![GroupRow {
                key: "level".into(),
                value: "write".into(),
                choices: vec![],
                multi: false,
                dynamic: false,
            }],
        );
        assert_eq!(app.group_rows.as_ref().unwrap()[0].value, "read");
    }

    #[test]
    fn groups_tab_rows_cycle_choices_and_accept_text() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right)); // LoadGroups ещё не был: вкладка загрузится командой
        app.set_group_rows(
            "default",
            vec![
                GroupRow {
                    key: "level".into(),
                    value: "read".into(),
                    choices: vec!["read".into(), "write".into(), "destructive".into()],
                    multi: false,
                    dynamic: false,
                },
                GroupRow {
                    key: "toolsets".into(),
                    value: String::new(),
                    choices: vec![],
                    multi: false,
                    dynamic: false,
                },
            ],
        );
        // Enter на строке с допустимыми значениями циклит их.
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.group_rows.as_ref().unwrap()[0].value, "write");
        app.handle_key(key(KeyCode::Char('j')));
        // Enter на строке без значений открывает ввод.
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(
            app.input,
            Some(Input::GroupValue { ref key, .. }) if key == "toolsets"
        ));
        for c in "pages".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.group_rows.as_ref().unwrap()[1].value, "pages");
        assert!(app.status.contains("unsaved"), "{}", app.status);
        // s сохраняет черновик строк выбранной группы.
        let command = app.handle_key(key(KeyCode::Char('s')));
        assert_eq!(
            command,
            Command::SaveGroup {
                name: "default".into(),
                values: vec![
                    ("level".into(), "write".into()),
                    ("toolsets".into(), "pages".into()),
                ],
            }
        );
    }

    #[test]
    fn a_dynamic_row_asks_the_adapter_for_live_choices() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        app.set_group_rows(
            "default",
            vec![GroupRow {
                key: "exclude paths".into(),
                value: "docs/old".into(),
                choices: vec![],
                multi: true,
                dynamic: true,
            }],
        );
        // Enter на живой строке не открывает чеклист, а просит адаптер.
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            Command::LoadGroupChoices {
                profile: "default".into(),
                name: "default".into(),
                key: "exclude paths".into(),
            }
        );
        assert!(app.input.is_none());
    }

    #[test]
    fn group_choices_open_with_saved_values_kept_and_marked() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        app.set_group_rows(
            "default",
            vec![GroupRow {
                key: "exclude paths".into(),
                value: "docs/old".into(),
                choices: vec![],
                multi: true,
                dynamic: true,
            }],
        );
        // Живой список пришёл: сохранённое, чего в нём нет, добавлено и отмечено.
        app.set_group_choices(
            "default",
            "exclude paths",
            Ok(vec!["docs/fresh".into(), "docs/kept".into()]),
        );
        let Some(Input::GroupChoices {
            options, checked, ..
        }) = &app.input
        else {
            panic!("{:?}", app.input);
        };
        assert_eq!(options, &["docs/fresh", "docs/kept", "docs/old"]);
        assert_eq!(checked, &[false, false, true]);
        // Сбой загрузки: чеклист не открыт, причина в статусе.
        app.handle_key(key(KeyCode::Esc));
        app.set_group_choices("default", "exclude paths", Err("offline".into()));
        assert!(app.input.is_none());
        assert!(app.status.contains("offline"), "{}", app.status);
    }

    #[test]
    fn a_multi_row_opens_the_checklist_and_applies_the_picked_values() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        app.set_group_rows(
            "default",
            vec![GroupRow {
                key: "toolsets".into(),
                value: "pages".into(),
                choices: vec!["all".into(), "pages".into(), "grids".into()],
                multi: true,
                dynamic: false,
            }],
        );
        // Enter открывает чеклист: отмечено то, что уже в значении строки.
        app.handle_key(key(KeyCode::Enter));
        let Some(Input::GroupChoices {
            options,
            checked,
            cursor,
            ..
        }) = &app.input
        else {
            panic!("{:?}", app.input);
        };
        assert_eq!(options, &["all", "pages", "grids"]);
        assert_eq!(checked, &[false, true, false]);
        assert_eq!(*cursor, 0);
        // Esc — отмена, черновик не тронут.
        app.handle_key(key(KeyCode::Esc));
        assert!(app.input.is_none());
        assert_eq!(app.group_rows.as_ref().unwrap()[0].value, "pages");
        // Снова открыть, курсор на grids, отметить, подтвердить.
        app.handle_key(key(KeyCode::Enter));
        app.handle_key(key(KeyCode::Char('j')));
        app.handle_key(key(KeyCode::Char('j')));
        app.handle_key(key(KeyCode::Char(' ')));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.input.is_none());
        assert_eq!(app.group_rows.as_ref().unwrap()[0].value, "pages,grids");
        assert!(app.status.contains("unsaved"), "{}", app.status);
        // Пустые варианты: выбирать нечего, чеклист не открывается.
        app.set_group_rows(
            "default",
            vec![GroupRow {
                key: "exclude".into(),
                value: String::new(),
                choices: vec![],
                multi: true,
                dynamic: false,
            }],
        );
        app.handle_key(key(KeyCode::Enter));
        assert!(app.input.is_none());
        assert!(app.status.contains("nothing to choose"), "{}", app.status);
    }

    #[test]
    fn groups_tab_creates_deletes_and_switches() {
        let mut app = agents_app();
        app.handle_key(key(KeyCode::Char('3')));
        // n открывает ввод имени группы.
        app.handle_key(key(KeyCode::Char('n')));
        assert!(matches!(app.input, Some(Input::NewGroup { .. })));
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Char('n')));
        for c in "news".chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            Command::AddGroup {
                name: "news".into()
            }
        );
        // Пустое имя не добавляет: ввод закрывается, как у переименования.
        app.handle_key(key(KeyCode::Char('n')));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.status.contains("empty"), "{}", app.status);
        assert!(app.input.is_none());
        // D удаляет выбранную группу.
        assert_eq!(
            app.handle_key(key(KeyCode::Char('D'))),
            Command::DeleteGroup {
                name: "default".into()
            }
        );
        // `[`/`]` сменяют группу и просят строки выбранной.
        app.handle_key(key(KeyCode::Char(']')));
        assert!(matches!(
            app.handle_key(key(KeyCode::Char(']'))),
            Command::LoadGroup {
                        ref profile,
                        ref name,
                    } if profile == "default" && name == "news"
        ));
    }

    #[test]
    fn call_results_open_and_close() {
        let mut app = app();
        app.set_call_result("t", Err("boom".into()));
        assert!(app.output.is_some());
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.output_scroll, 1);
        app.handle_key(key(KeyCode::Esc));
        assert!(app.output.is_none());
    }

    #[test]
    fn quits() {
        let mut app = app();
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Command::Quit);
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Command::Quit
        );
    }

    #[test]
    fn splits_arguments_with_quotes() {
        assert_eq!(
            split_args(r#"a=1 b="x y" c:='{"k": 1}' d="""#).unwrap(),
            ["a=1", "b=x y", r#"c:={"k": 1}"#, "d="]
        );
        assert!(split_args("a=\"open").is_err());
        assert!(split_args("  ").unwrap().is_empty());
    }
}
