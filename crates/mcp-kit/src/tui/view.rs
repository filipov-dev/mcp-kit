//! Отрисовка TUI.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};

use std::str::FromStr as _;

use super::GroupRow;
use super::app::{App, Focus, GroupsChecklist, Input, Tab};
use super::editor::{self, Row};
use crate::access::AccessLevel;
use crate::access::bindings::AgentEntry;
use crate::approval::ApprovalState;
use crate::call;
use crate::registrations::{self, Finding};

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    frame.render_widget(
        Line::from(vec![
            Span::from(format!(" {} ", app.bin)).bold(),
            Span::from(format!("— {} profiles", app.service)).dim(),
        ]),
        header,
    );
    let [left, right] =
        Layout::horizontal([Constraint::Length(28), Constraint::Min(30)]).areas(body);
    draw_profiles(frame, app, left);
    draw_details(frame, app, right);
    draw_footer(frame, app, footer);
    if let Some((title, text)) = &app.output {
        draw_output(frame, app, title, text);
    }
}

fn focused(app: &App, focus: Focus) -> Style {
    if app.focus == focus && app.output.is_none() {
        Style::new().bold()
    } else {
        Style::new().dim()
    }
}

fn level_style(level: AccessLevel) -> Style {
    match level {
        AccessLevel::Read => Style::new().green(),
        AccessLevel::Write => Style::new().yellow(),
        AccessLevel::Destructive => Style::new().red(),
    }
}

fn draw_profiles(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Profiles ")
        .border_style(focused(app, Focus::Profiles));
    if let Some(err) = &app.load_error {
        frame.render_widget(
            Paragraph::new(err.as_str())
                .wrap(Wrap { trim: true })
                .block(block),
            area,
        );
        return;
    }
    let items: Vec<ListItem<'_>> = app
        .profiles
        .iter()
        .map(|entry| {
            let level = entry
                .verified
                .as_ref()
                .map(|v| v.effective.level)
                .unwrap_or(AccessLevel::Read);
            let warn = match &entry.verified {
                Ok(v) if v.is_effective() => "",
                _ => " !",
            };
            ListItem::new(Line::from(vec![
                Span::from(entry.view.name.clone()),
                Span::from("  "),
                Span::styled(level.as_str(), level_style(level)),
                Span::from(warn).red().bold(),
            ]))
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_symbol("› ")
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
        area,
        &mut state,
    );
}

fn draw_details(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(focused(app, Focus::Details));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let [tabs_area, content] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    let selected = Tab::ALL.iter().position(|t| *t == app.tab).unwrap_or(0);
    frame.render_widget(
        Tabs::new(
            Tab::ALL
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{} {}", i + 1, t.title())),
        )
        .select(selected)
        .highlight_style(Style::new().bold().reversed()),
        tabs_area,
    );
    if app.current().is_none() {
        frame.render_widget(
            Paragraph::new(format!(
                "No profiles. Create one with `{} auth login`.",
                app.bin
            )),
            content,
        );
        return;
    }
    match app.tab {
        Tab::Overview => draw_overview(frame, app, content),
        Tab::Settings => draw_settings(frame, app, content),
        Tab::Groups => draw_groups(frame, app, content),
        Tab::Agents => draw_agents(frame, app, content),
        Tab::Account => draw_account(frame, app, content),
        Tab::Tools => draw_tools(frame, app, content),
    }
}

fn field_line(label: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::from(format!("{label:<22}")).dim(),
        Span::from(value.into()),
    ])
}

fn approval_lines(app: &App) -> Vec<Line<'static>> {
    let Some(entry) = app.current() else {
        return Vec::new();
    };
    let verified = match &entry.verified {
        Ok(verified) => verified,
        Err(err) => return vec![field_line("Access", format!("error: {err}")).red()],
    };
    let mut lines = vec![
        field_line("Access in profile", verified.configured.summary()),
        Line::from(vec![
            Span::from(format!("{:<22}", "Effective access")).dim(),
            Span::styled(
                verified.effective.summary(),
                level_style(verified.effective.level),
            ),
        ]),
    ];
    let state = match &verified.state {
        ApprovalState::NotRequired => "not used on this system (access is set by the key)".into(),
        ApprovalState::ReadOnly => "nothing to approve (read-only)".into(),
        ApprovalState::Approved => "approved on this Mac".into(),
        ApprovalState::Missing => "NOT approved (read-only); tab 2, s: approve".into(),
        ApprovalState::Exceeds { approved } => format!(
            "only `{}` approved; tab 2, s: approve more",
            approved.summary()
        ),
        ApprovalState::Unavailable(reason) => format!("cannot read the keychain: {reason}"),
    };
    let line = field_line("Approval", state);
    lines.push(if verified.is_effective() {
        line
    } else {
        line.red()
    });
    lines
}

fn draw_overview(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let Some(entry) = app.current() else { return };
    let mut lines = vec![field_line("Profile", entry.view.name.clone()).bold()];
    lines.extend(
        entry
            .view
            .fields
            .iter()
            .map(|f| field_line(&f.label, f.value.clone())),
    );
    lines.push(Line::default());
    lines.extend(approval_lines(app));
    let regs = app.registration_findings();
    let problems = regs.iter().filter(|(_, f)| !f.is_empty()).count();
    lines.push(field_line(
        "MCP clients",
        match (regs.len(), problems) {
            (0, _) => "not registered".to_owned(),
            (n, 0) => format!("{n} registration(s)"),
            (n, p) => format!("{n} registration(s), {p} need attention (tab 4)"),
        },
    ));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn draw_settings(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let Some(config) = app.shown_config() else {
        return;
    };
    let approval = approval_lines(app);
    let width = usize::from(area.width.max(1));
    let height: usize = approval
        .iter()
        .map(|line| line.width().div_ceil(width).max(1))
        .sum();
    let [approval_area, list_area, help_area] = Layout::vertical([
        Constraint::Length(u16::try_from(height + 1).unwrap_or(u16::MAX)),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .areas(area);
    frame.render_widget(
        Paragraph::new(approval).wrap(Wrap { trim: false }),
        approval_area,
    );

    let enabled = app.spec.enabled_toolsets(&config);
    let items: Vec<ListItem<'_>> = app
        .setting_rows()
        .into_iter()
        .map(|row| {
            let (label, value) = editor::describe(&app.spec, &config, row);
            let toolset = match row {
                Row::Toolset(index) => app.spec.toolsets.get(index),
                _ => None,
            };
            ListItem::new(match (row, toolset) {
                (Row::Level, _) => {
                    let mut line = vec![Span::from(format!("{label:<22}")).dim()];
                    for option in AccessLevel::ALL {
                        let name = option.as_str();
                        let text = format!(" [{}] {name} ", &name[..1]);
                        line.push(if option == config.access.level {
                            Span::styled(text, level_style(option).reversed())
                        } else {
                            Span::from(text).dim()
                        });
                    }
                    Line::from(line)
                }
                (_, Some(toolset)) => Line::from(vec![
                    Span::from(format!("{label:<22}")).dim(),
                    Span::from(if enabled.contains(&toolset.slug.as_str()) {
                        "[x] "
                    } else {
                        "[ ] "
                    }),
                    Span::from(format!("{value}  ")),
                    Span::from(toolset.description.clone()).dim(),
                ]),
                _ => field_line(&label, value),
            })
        })
        .collect();
    let mut state = ListState::default()
        .with_selected((app.focus == Focus::Details).then_some(app.row_selected));
    frame.render_stateful_widget(
        List::new(items)
            .highlight_symbol("› ")
            .highlight_style(Style::new().add_modifier(Modifier::BOLD)),
        list_area,
        &mut state,
    );
    let state = if app.draft.is_some() {
        Span::from("UNSAVED ").yellow().bold()
    } else {
        Span::default()
    };
    let help = vec![
        Line::from(vec![
            state,
            Span::from("s save · u discard · Enter change · x remove or reset").dim(),
        ]),
        Line::from("r/w/d level · a directory · t tools file · toolsets: * all, 0 default").dim(),
    ];
    frame.render_widget(Paragraph::new(help), help_area);
}

fn draw_registrations(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let rows = app.client_rows();
    let mut lines = Vec::new();
    if rows.is_empty() {
        lines.push(Line::from(format!(
            "Not registered in Claude Code or Codex. Register with `{} connect`.",
            app.bin
        )));
    }
    for (i, reg) in rows.into_iter().enumerate() {
        let marker = if i == app.registration_selected && app.focus == Focus::Details {
            "› "
        } else {
            "  "
        };
        let mut head = vec![
            Span::from(marker),
            Span::from(format!("{} ", reg.client.display_name())).bold(),
            Span::from(format!("`{}` ({})", reg.name, reg.scope)),
        ];
        if !reg.enabled {
            head.push(Span::from(" disabled").dim());
        }
        lines.push(Line::from(head));
        lines.push(
            Line::from(format!(
                "    {} {}",
                reg.command.display(),
                reg.args.join(" ")
            ))
            .dim(),
        );
        if !reg.env_names.is_empty() {
            lines.push(Line::from(format!("    env: {}", reg.env_names.join(", "))).dim());
        }
        if !app.has_profile(&reg.serve.profile) {
            let name = &reg.serve.profile;
            lines.push(Line::from(format!("    profile `{name}` is not in profiles.toml")).red());
        }
        for finding in registrations::check(reg) {
            let line = Line::from(format!("    {finding}"));
            lines.push(match finding {
                Finding::RemovedFlags(_) | Finding::UnknownArgs(_) => line.red(),
                Finding::NotServe => line.dim(),
            });
        }
    }
    for problem in &app.registrations.problems {
        lines.push(Line::from(format!("cannot read {problem}")).red());
    }
    lines.push(Line::default());
    lines.push(
        Line::from("f register the selected entry again: only `serve --profile <name>`").dim(),
    );
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

/// Дата и время unix-времени в UTC (`YYYY-MM-DD HH:MM`) для `last_seen` агентов. Без
/// внешних зависимостей: days-from-civil (Hinnant) в обе стороны.
fn format_seen(secs: u64) -> String {
    if secs == 0 {
        return "granted without a connection".into();
    }
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rest / 3_600,
        (rest % 3_600) / 60
    )
}

/// Агент одной строкой: `+` — есть группы (зелёным), `-` — нет (тускло).
fn agent_item(entry: &AgentEntry) -> ListItem<'static> {
    let marker = if entry.groups.is_empty() { "-" } else { "+" };
    let exe = entry
        .record
        .exe
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "-".into());
    let groups = match entry.groups.as_slice() {
        [] => String::new(),
        groups => format!("  → {}", groups.join(", ")),
    };
    let unknown = if entry.record.known {
        String::new()
    } else {
        "  (unknown process)".into()
    };
    let line = Line::from(vec![
        Span::from(format!("{marker} {:<16} ", entry.key)),
        Span::from(exe).dim(),
        Span::from(format!(" {}", format_seen(entry.record.last_seen))),
        Span::from(groups).bold(),
        Span::from(unknown).dim(),
    ]);
    if entry.groups.is_empty() {
        ListItem::new(line.dim())
    } else {
        ListItem::new(line.green())
    }
}

/// Строки галочек групп: `[x]`/`[ ]` и имя, курсор — `›`.
fn check_lines(focused: bool, checklist: &GroupsChecklist) -> Vec<Line<'static>> {
    (0..checklist.names.len())
        .map(|index| {
            let checked = checklist.checked.get(index).copied().unwrap_or(false);
            let mark = if checked { "[x]" } else { "[ ]" };
            let name = checklist.names.get(index).map(String::as_str).unwrap_or("");
            let cursor = if focused && index == checklist.cursor {
                "› "
            } else {
                "  "
            };
            Line::from(format!("{cursor}{mark} {name}"))
        })
        .collect()
}

/// Вкладка Agents: список агентов с галочками групп сверху, регистрации блоком снизу.
fn draw_agents(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let [agents_area, hint_area, registrations_area] = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .areas(area);
    match &app.agents {
        None => frame.render_widget(Paragraph::new("Loading agents…"), agents_area),
        Some(Err(err)) => frame.render_widget(
            Paragraph::new(format!("cannot list agents: {err}\n\ng reload"))
                .wrap(Wrap { trim: false }),
            agents_area,
        ),
        Some(Ok(entries)) => {
            let items: Vec<ListItem<'_>> = entries.iter().map(agent_item).collect();
            let mut state = ListState::default().with_selected(
                (app.focus == Focus::Details && !entries.is_empty()).then_some(app.agent_selected),
            );
            let list = List::new(items)
                .highlight_symbol("› ")
                .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
            match &app.agent_groups {
                Some(checklist) => {
                    let [list_area, checks_area] =
                        Layout::vertical([Constraint::Min(3), Constraint::Min(1)])
                            .areas(agents_area);
                    frame.render_stateful_widget(list, list_area, &mut state);
                    let lines = check_lines(app.focus == Focus::Details, checklist);
                    frame.render_widget(Paragraph::new(lines), checks_area);
                }
                None => frame.render_stateful_widget(list, agents_area, &mut state),
            }
        }
    }
    let hint = match &app.agent_groups {
        Some(_) => "Space toggle · s save · Esc discard".to_owned(),
        None => {
            "Enter groups · x forget · g reload · [ ] registration · f register again".to_owned()
        }
    };
    frame.render_widget(Line::from(hint).dim(), hint_area);
    // Регистрации не исчезли: тот же список блоком под агентами.
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Registrations ")
        .border_style(focused(app, Focus::Details));
    let inner = block.inner(registrations_area);
    frame.render_widget(block, registrations_area);
    draw_registrations(frame, app, inner);
}

/// Вкладка Groups: полоса групп со строками содержимого выбранной группы.
fn draw_groups(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let [bar_area, rows_area, help_area] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    match &app.groups {
        None => frame.render_widget(Paragraph::new("Groups are not loaded"), bar_area),
        Some(Err(err)) => frame.render_widget(
            Paragraph::new(format!("cannot list groups: {err}")),
            bar_area,
        ),
        Some(Ok(groups)) => {
            let total = groups.len();
            let mut spans =
                vec![Span::from(format!("Group {}/{}:", app.group_selected + 1, total)).dim()];
            for (index, group) in groups.iter().enumerate() {
                // `+` — на группу ссылается связка агента.
                let plus = if group.referenced { "+" } else { "" };
                let mut span = Span::from(format!(" · {}{plus}", group.name));
                if index == app.group_selected {
                    span = span.reversed();
                } else if !group.saved {
                    span = span.dim();
                }
                spans.push(span);
            }
            let bar = vec![
                Line::from(spans),
                Line::from("(+ bound to agents; dim: no saved rules)").dim(),
            ];
            frame.render_widget(Paragraph::new(bar), bar_area);
        }
    }
    // Чеклист мультивыбора: строки группы сжимаются до нужной высоты, варианты
    // занимают остальное место и прокручиваются к курсору (список может быть
    // длиннее экрана — дерево страниц).
    let choices = match &app.input {
        Some(Input::GroupChoices {
            options,
            checked,
            cursor,
            ..
        }) => Some((options, checked, *cursor)),
        _ => None,
    };
    let rows_area = if let Some((options, checked, cursor)) = &choices {
        let rows_height = app.group_rows.as_ref().map_or(1, Vec::len) as u16;
        let [rows_area, choices_area] =
            Layout::vertical([Constraint::Length(rows_height), Constraint::Min(1)])
                .areas(rows_area);
        let items: Vec<ListItem<'static>> = options
            .iter()
            .enumerate()
            .map(|(index, option)| {
                let picked = checked.get(index).copied().unwrap_or(false);
                let mark = if picked { "[x]" } else { "[ ]" };
                let caret = if index == *cursor { "› " } else { "  " };
                ListItem::new(format!("{caret}{mark} {option}"))
            })
            .collect();
        let mut state = ListState::default().with_selected(Some(*cursor));
        frame.render_stateful_widget(List::new(items), choices_area, &mut state);
        rows_area
    } else {
        rows_area
    };
    match &app.group_rows {
        None => frame.render_widget(Paragraph::new("loading…"), rows_area),
        Some(rows) => {
            let items: Vec<ListItem<'_>> = rows.iter().map(group_row_item).collect();
            let mut state = ListState::default()
                .with_selected((app.focus == Focus::Details).then_some(app.group_row_selected));
            frame.render_stateful_widget(
                List::new(items)
                    .highlight_symbol("› ")
                    .highlight_style(Style::new().add_modifier(Modifier::BOLD)),
                rows_area,
                &mut state,
            );
        }
    }
    let help = if choices.is_some() {
        "Space toggle · Enter apply · Esc discard"
    } else {
        "[ ] group · Enter cycle · n new group · D delete · s save group"
    };
    frame.render_widget(Line::from(help).dim(), help_area);
}

/// Строка содержимого группы: допустимые значения показываются целиком, выбранное
/// выделено.
fn group_row_item(row: &GroupRow) -> ListItem<'static> {
    let label = Span::from(format!("{:<22}", row.key)).dim();
    if row.multi {
        // Мультивыбор: выбранные через запятую (чеклист открывается Enter);
        // перечислять все варианты в строке — слишком шумно.
        let value = if row.value.is_empty() {
            "-".to_owned()
        } else {
            row.value.clone()
        };
        ListItem::new(Line::from(vec![label, Span::from(value)]))
    } else if row.choices.is_empty() {
        let value = if row.value.is_empty() {
            "-".to_owned()
        } else {
            row.value.clone()
        };
        ListItem::new(Line::from(vec![label, Span::from(value)]))
    } else {
        let mut spans = vec![label];
        for choice in &row.choices {
            let text = format!(" [{choice}] ");
            if choice == &row.value {
                // Уровень доступа красится как на вкладке Settings.
                let style = AccessLevel::from_str(choice).map_or_else(
                    |_| Style::new().reversed(),
                    |level| level_style(level).reversed(),
                );
                spans.push(Span::styled(text, style));
            } else {
                spans.push(Span::from(text).dim());
            }
        }
        ListItem::new(Line::from(spans))
    }
}

fn draw_account(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let Some(entry) = app.current() else { return };
    let lines = match app.account.get(&entry.view.name) {
        None => vec![Line::from(format!(
            "Press c to check the key in {} (one API request).",
            app.service
        ))],
        Some(Err(err)) => vec![Line::from(format!("check failed: {err}")).red()],
        Some(Ok(fields)) => {
            let mut lines: Vec<Line<'_>> = fields
                .iter()
                .map(|f| field_line(&f.label, f.value.clone()))
                .collect();
            lines.push(Line::default());
            lines.push(Line::from("c check again").dim());
            lines
        }
    };
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn draw_tools(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let tools = match app.current_tools() {
        None => {
            frame.render_widget(Paragraph::new("Loading tools…"), area);
            return;
        }
        Some(Err(err)) => {
            frame.render_widget(
                Paragraph::new(format!("cannot list tools: {err}\n\nc retry"))
                    .wrap(Wrap { trim: false }),
                area,
            );
            return;
        }
        Some(Ok(_)) => app.tool_rows(),
    };
    let width = tools.iter().map(|t| t.name.len()).max().unwrap_or(0);
    let items: Vec<ListItem<'_>> = tools
        .iter()
        .map(|tool| {
            let level = call::tool_access(tool);
            ListItem::new(Line::from(vec![
                Span::from(format!("{:<width$}  ", tool.name)),
                Span::styled(format!("{:<11}  ", level.as_str()), level_style(level)),
                Span::from(call::tool_summary(tool).to_owned()).dim(),
            ]))
        })
        .collect();
    let [list_area, help] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
    let mut state = ListState::default().with_selected(
        (app.focus == Focus::Details && !tools.is_empty()).then_some(app.tool_selected),
    );
    frame.render_stateful_widget(
        List::new(items)
            .highlight_symbol("› ")
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
        list_area,
        &mut state,
    );
    frame.render_widget(
        Line::from(format!(
            "{} tools · Enter call · ? schema · c reload",
            tools.len()
        ))
        .dim(),
        help,
    );
}

fn draw_footer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let line = match &app.input {
        Some(Input::Setting { row, text }) => Line::from(vec![
            Span::from(format!(" {}: ", setting_prompt(app, *row))).bold(),
            Span::from(text.clone()),
            Span::from("▏"),
        ]),
        Some(Input::ToolArgs { tool, text }) => Line::from(vec![
            Span::from(format!(" {tool} ")).bold(),
            Span::from(text.clone()),
            Span::from("▏"),
        ]),
        Some(Input::RenameProfile { old, text }) => Line::from(vec![
            Span::from(format!(" rename `{old}` to: ")).bold(),
            Span::from(text.clone()),
            Span::from("▏"),
        ]),
        Some(Input::NewGroup { text }) => Line::from(vec![
            Span::from(" new group name: ").bold(),
            Span::from(text.clone()),
            Span::from("▏"),
        ]),
        Some(Input::GroupValue { name, key, text }) => Line::from(vec![
            Span::from(format!(" {name} {key}: ")).bold(),
            Span::from(text.clone()),
            Span::from("▏"),
        ]),
        // Подтверждения и чеклист показываются строкой состояния: вопрос уже в статусе.
        Some(Input::ConfirmDestructive { .. })
        | Some(Input::DeleteProfile { .. })
        | Some(Input::GroupChoices { .. })
        | None => Line::from(format!(" {}", app.status)).dim(),
    };
    frame.render_widget(line, area);
}

/// Что вводится в строке настройки.
fn setting_prompt(app: &App, row: Row) -> String {
    match row {
        Row::AddPath => "Directory (absolute path)".to_owned(),
        Row::AddToolsFile => "Tools file (absolute path)".to_owned(),
        row => {
            let config = app.shown_config().unwrap_or_default();
            let (label, _) = editor::describe(&app.spec, &config, row);
            format!("{label} (empty: default)")
        }
    }
}

fn draw_output(frame: &mut Frame<'_>, app: &App, title: &str, text: &str) {
    let area = frame.area();
    let popup = Rect {
        x: area.x + 2,
        y: area.y + 1,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(3),
    };
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(text.to_owned())
            .wrap(Wrap { trim: false })
            .scroll((app.output_scroll, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" {title} · Esc close ")),
            ),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyCode;

    use super::*;
    use crate::access::ProfileAccess;
    use crate::access::registry::AgentRecord;
    use crate::approval::Verified;
    use crate::registrations::Found;
    use crate::settings::ProfileConfig;
    use crate::tui::{Field, GroupTab, ProfileView};

    fn render(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_a_profile_that_is_not_approved() {
        let mut app = App::new("x-mcp", "X", editor::tests::spec());
        app.load(
            Ok(vec![ProfileView {
                name: "work".into(),
                config: ProfileConfig {
                    access: ProfileAccess::new(AccessLevel::Write, vec![]),
                    ..Default::default()
                },
                fields: vec![Field::new("Organization", "42")],
            }]),
            |_, access| {
                Ok(Verified {
                    configured: access.clone(),
                    effective: ProfileAccess::read_only(),
                    state: ApprovalState::Missing,
                })
            },
            Found::default(),
        );
        let screen = render(&app);
        assert!(screen.contains("x-mcp"), "{screen}");
        assert!(screen.contains("work  read !"), "{screen}");
        assert!(screen.contains("Organization"), "{screen}");
        assert!(screen.contains("NOT approved"), "{screen}");
        assert!(screen.contains("not registered"), "{screen}");

        app.tab = Tab::Settings;
        app.focus = Focus::Details;
        app.handle_key(KeyCode::Char('d').into());
        let screen = render(&app);
        for text in [
            "s: approve",
            "[w] write",
            "Secret values",
            "60 (default)",
            "UNSAVED s save",
            "0 default ",
        ] {
            assert!(screen.contains(text), "{text}: {screen}");
        }
        // Список прокручивается до выбранной строки.
        app.row_selected = app.setting_rows().len() - 1;
        let screen = render(&app);
        assert!(screen.contains("[ ] builds"), "{screen}");
    }

    #[test]
    fn renders_without_profiles() {
        let mut app = App::new("x-mcp", "X", editor::tests::spec());
        app.load(Ok(vec![]), |_, _| unreachable!(), Found::default());
        assert!(render(&app).contains("x-mcp auth login"));
    }

    fn agent(key: &str, groups: &[&str]) -> AgentEntry {
        AgentEntry {
            key: key.into(),
            record: AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: !key.starts_with("unknown-"),
                first_seen: 1,
                last_seen: 1,
            },
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    fn group(name: &str) -> GroupTab {
        GroupTab {
            name: name.into(),
            saved: true,
            referenced: false,
        }
    }

    #[test]
    fn agents_tab_shows_agents_and_the_registrations_block() {
        let mut app = App::new("x-mcp", "X", editor::tests::spec());
        app.load(
            Ok(vec![ProfileView {
                name: "work".into(),
                config: ProfileConfig::default(),
                fields: Vec::new(),
            }]),
            |_, access| {
                Ok(Verified {
                    configured: access.clone(),
                    effective: access.clone(),
                    state: ApprovalState::NotRequired,
                })
            },
            Found::default(),
        );
        app.set_agents(
            "work",
            Ok(vec![
                agent("claude", &["default"]),
                agent("unknown-zsh", &[]),
            ]),
        );
        app.set_groups(Ok(vec![group("default")]));
        app.tab = Tab::Agents;
        app.focus = Focus::Details;
        let screen = render(&app);
        assert!(screen.contains(" Registrations "), "{screen}");
        assert!(screen.contains("claude"), "{screen}");
        assert!(screen.contains("→ default"), "{screen}");
        // Без групп агент тусклый, с неизвестным процессом — помечен.
        assert!(screen.contains("unknown process"), "{screen}");
        assert!(screen.contains("Enter groups"), "{screen}");
        // Открытые галочки групп рисуются под списком.
        app.handle_key(KeyCode::Enter.into());
        let screen = render(&app);
        assert!(screen.contains("[x] default"), "{screen}");
        assert!(screen.contains("Space toggle"), "{screen}");
    }

    #[test]
    fn groups_tab_shows_the_bar_and_the_rows() {
        let mut app = App::new("x-mcp", "X", editor::tests::spec());
        app.load(
            Ok(vec![ProfileView {
                name: "work".into(),
                config: ProfileConfig::default(),
                fields: Vec::new(),
            }]),
            |_, access| {
                Ok(Verified {
                    configured: access.clone(),
                    effective: access.clone(),
                    state: ApprovalState::NotRequired,
                })
            },
            Found::default(),
        );
        app.set_groups(Ok(vec![group("default"), group("news")]));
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
                    value: "pages".into(),
                    choices: Vec::new(),
                    multi: false,
                    dynamic: false,
                },
            ],
        );
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        let screen = render(&app);
        assert!(screen.contains("Group 1/2:"), "{screen}");
        assert!(screen.contains("· default"), "{screen}");
        assert!(screen.contains("(+ bound to agents"), "{screen}");
        assert!(screen.contains("level"), "{screen}");
        assert!(screen.contains(" [read] "), "{screen}");
        assert!(screen.contains(" [write] "), "{screen}");
        assert!(screen.contains("pages"), "{screen}");
        assert!(screen.contains("n new group"), "{screen}");
        assert!(screen.contains("s save group"), "{screen}");
    }

    #[test]
    fn groups_tab_shows_the_choices_checklist_when_open() {
        let mut app = App::new("x-mcp", "X", crate::tui::editor::tests::spec());
        app.load(
            Ok(vec![ProfileView {
                name: "default".into(),
                config: ProfileConfig::default(),
                fields: Vec::new(),
            }]),
            |_, access| {
                Ok(Verified {
                    configured: access.clone(),
                    effective: access.clone(),
                    state: ApprovalState::NotRequired,
                })
            },
            Found::default(),
        );
        app.set_groups(Ok(vec![group("default")]));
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
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        app.input = Some(Input::GroupChoices {
            name: "default".into(),
            key: "toolsets".into(),
            options: vec!["all".into(), "pages".into(), "grids".into()],
            checked: vec![false, true, false],
            cursor: 1,
        });
        let screen = render(&app);
        assert!(screen.contains("[x] pages"), "{screen}");
        assert!(screen.contains("[ ] all"), "{screen}");
        assert!(screen.contains("[ ] grids"), "{screen}");
        assert!(screen.contains("Space toggle"), "{screen}");
        // Строка-мультивыбор без перечисления всех вариантов в строке.
        assert!(screen.contains("toolsets"), "{screen}");
        assert!(!screen.contains(" [all] "), "{screen}");
    }

    #[test]
    fn the_seen_time_is_formatted_in_utc() {
        assert_eq!(format_seen(0), "granted without a connection");
        assert_eq!(format_seen(951_782_400), "2000-02-29 00:00");
        assert_eq!(format_seen(1_764_000_000), "2025-11-24 16:00");
    }
}
