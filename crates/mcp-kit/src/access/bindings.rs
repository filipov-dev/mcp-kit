//! Связки агентов с профилями: кому выданы права и через какие группы.
//!
//! Связка `{agent, groups}` перечисляет группы ([`super::groups`]), содержимое которых
//! действует для агента на этом профиле; правила всех групп объединяются (ИЛИ) —
//! содержимое группы сервер решает сам. Связки — одобренное значение в системном
//! хранилище (`<bin>.agents`, учётная запись — имя профиля). По умолчанию связок нет;
//! выдача на macOS — после подтверждения владельца (Touch ID или пароль), как расширение.
//! Вписать связку прямо в `agents.toml` нельзя: источник прав — хранилище.
//!
//! Читаются прежние форматы: массив имён агентов (группа `default` у всех) и связки с
//! одной группой (`{agent, group}`).

use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::agent::Identity;
use super::groups::validate_group_name;
use super::registry::{AgentRecord, AgentRegistry};
use crate::approval::policy::{
    Approvable, PolicyStore, platform_policy_store, save_policy_with as kit_save,
};
use crate::approval::{ApprovalError, ApproveOutcome, Presence};

/// Вид одобренного значения: связки агентов профиля (`<bin>.agents`).
pub const AGENTS_KIND: &str = "agents";

/// Связка агента с профилем: какие группы правил действуют для этого агента.
///
/// Пишется как `{"agent":…,"groups":[…]}`; читаются и прежние форматы — `{agent, group}`
/// (одна группа) и массив имён агентов (группа default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Binding {
    /// Ключ агента (как в `agents.toml`): `claude`, `unknown-zsh`.
    pub agent: String,
    /// Имена групп правил ([`super::groups`]); отсортированы и без повторов.
    pub groups: Vec<String>,
}

/// Связка из хранилища в любом из прежних форматов.
#[derive(Deserialize)]
#[serde(untagged)]
enum BindingRaw {
    /// Агент и группы.
    Multi { agent: String, groups: Vec<String> },
    /// Одна группа.
    Single { agent: String, group: String },
}

/// Приводит связку к текущему виду: группы сортируются, повторы убираются.
fn normalized(agent: String, mut groups: Vec<String>) -> Binding {
    groups.sort();
    groups.dedup();
    Binding { agent, groups }
}

/// Связки агентов профиля. Минимальное значение — никого; новый агент или новая группа у
/// существующего — расширение.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ApprovedBindings(pub Vec<Binding>);

/// Читает связки в любом из прежних форматов (см. [`Binding`]): значение — массив,
/// а не строка-обёртка.
impl<'de> Deserialize<'de> for ApprovedBindings {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let raw = serde_json::to_string(&value).map_err(serde::de::Error::custom)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl ApprovedBindings {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).context("invalid JSON")?;
        match value {
            // Прежний формат: массив имён агентов строками, у всех группа default.
            serde_json::Value::Array(items) if items.iter().all(serde_json::Value::is_string) => {
                let agents: Vec<String> = serde_json::from_value(serde_json::Value::Array(items))
                    .context("old agents format")?;
                Ok(Self(
                    agents
                        .into_iter()
                        .map(|agent| Binding {
                            agent,
                            groups: vec![super::groups::DEFAULT_GROUP.to_owned()],
                        })
                        .collect(),
                ))
            }
            // Текущий формат: массив связок объектами.
            serde_json::Value::Array(bindings) => {
                let bindings: Vec<BindingRaw> =
                    serde_json::from_value(serde_json::Value::Array(bindings))
                        .context("invalid bindings")?;
                Ok(Self(
                    bindings
                        .into_iter()
                        .map(|raw| match raw {
                            BindingRaw::Multi { agent, groups } => normalized(agent, groups),
                            BindingRaw::Single { agent, group } => normalized(agent, vec![group]),
                        })
                        .collect(),
                ))
            }
            other => bail!("expected an array, got {other}"),
        }
    }

    fn binding(&self, agent: &str) -> Option<&Binding> {
        self.0.iter().find(|binding| binding.agent == agent)
    }
}

impl Approvable for ApprovedBindings {
    fn minimal() -> Self {
        Self(Vec::new())
    }

    fn widens(&self, previous: &Self) -> bool {
        self.0
            .iter()
            .any(|binding| match previous.binding(&binding.agent) {
                // Новый агент — расширение.
                None => true,
                // Новая группа у существующего тоже: группа может быть шире прежних.
                Some(old) => binding
                    .groups
                    .iter()
                    .any(|group| !old.groups.contains(group)),
            })
    }

    fn summary(&self) -> String {
        match self.0.len() {
            0 => "no agents to use this profile".into(),
            1 => binding_summary(&self.0[0]),
            2 => format!(
                "{} and {}",
                binding_summary(&self.0[0]),
                binding_summary(&self.0[1])
            ),
            _ => format!(
                "{} and {} more",
                binding_summary(&self.0[0]),
                self.0.len() - 1
            ),
        }
    }
}

fn binding_summary(binding: &Binding) -> String {
    let groups = match binding.groups.len() {
        0 => "no group".to_owned(),
        1 => format!("the group `{}`", binding.groups[0]),
        _ => {
            let list: Vec<String> = binding
                .groups
                .iter()
                .map(|group| format!("`{group}`"))
                .collect();
            format!("the groups {}", list.join(" and "))
        }
    };
    format!(
        "the agent {} to use this profile by {}",
        binding.agent, groups
    )
}

/// [`load_bindings`] из явного хранилища.
pub fn load_bindings_with(store: &dyn PolicyStore, profile: &str) -> anyhow::Result<Vec<Binding>> {
    let raw = store.load(profile).map_err(|err| {
        anyhow!(
            "cannot read the approved agents of profile `{profile}` from the system keychain: \
             {err}"
        )
    })?;
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => ApprovedBindings::parse(&raw)
            .map(|bindings| bindings.0)
            .with_context(|| {
                format!("the approved agents of profile `{profile}` cannot be parsed")
            }),
    }
}

/// Группы агента `key` на профиле; пустой список — связки нет, доступа нет.
pub fn bound_groups(bin: &str, profile: &str, key: &str) -> anyhow::Result<Vec<String>> {
    let store = platform_policy_store(bin, AGENTS_KIND).map_err(|err| anyhow!(err))?;
    bound_groups_with(&store, profile, key)
}

/// [`bound_groups`] из явного хранилища.
pub fn bound_groups_with(
    store: &dyn PolicyStore,
    profile: &str,
    key: &str,
) -> anyhow::Result<Vec<String>> {
    Ok(load_bindings_with(store, profile)?
        .into_iter()
        .find(|binding| binding.agent == key)
        .map(|binding| binding.groups)
        .unwrap_or_default())
}

/// Сохраняет связки; расширение — после подтверждения владельца, отзыв — без запроса.
pub fn save_bindings(bin: &str, profile: &str, bindings: Vec<Binding>) -> anyhow::Result<()> {
    let store = platform_policy_store(bin, AGENTS_KIND).map_err(|err| anyhow!(err))?;
    let presence = crate::approval::platform_presence();
    save_bindings_with(&store, bin, presence.as_deref(), profile, bindings)
}

/// [`save_bindings`] с явными хранилищем и подтверждением (`None` — платформа без него).
pub fn save_bindings_with(
    store: &dyn PolicyStore,
    bin: &str,
    presence: Option<&dyn Presence>,
    profile: &str,
    bindings: Vec<Binding>,
) -> anyhow::Result<()> {
    for binding in &bindings {
        validate_agent_key(&binding.agent)?;
        for group in &binding.groups {
            validate_group_name(group)?;
        }
    }
    // Связки одного агента сливаются: у агента один набор групп, а не две связки.
    let mut merged: Vec<Binding> = Vec::new();
    for binding in bindings {
        match merged
            .iter_mut()
            .find(|existing| existing.agent == binding.agent)
        {
            Some(existing) => existing.groups.extend(binding.groups),
            None => merged.push(binding),
        }
    }
    let mut bindings = merged;
    for binding in &mut bindings {
        let groups = std::mem::take(&mut binding.groups);
        *binding = normalized(binding.agent.clone(), groups);
    }
    bindings.sort_by(|a, b| a.agent.cmp(&b.agent));
    let target = format!("{bin} profile \"{profile}\"");
    match kit_save(
        store,
        presence,
        profile,
        &target,
        &ApprovedBindings(bindings),
    ) {
        Ok(ApproveOutcome::SavedAfterPrompt | ApproveOutcome::SavedWithoutPrompt)
        | Ok(ApproveOutcome::Removed) => Ok(()),
        Err(ApprovalError::Denied(reason)) => Err(anyhow!(
            "the owner did not approve the new agents of profile `{profile}` ({reason}); the \
             previous agents stay in effect"
        )),
        Err(err) => Err(anyhow!(err))
            .with_context(|| format!("failed to save the agents of profile `{profile}`")),
    }
}

/// Перезаписывает связки без одобрения: для миграции прежних версий, где набор агентов
/// уже одобрен в старом формате, а меняется только форма записи.
pub fn rewrite_bindings_raw(
    store: &dyn PolicyStore,
    profile: &str,
    bindings: &[Binding],
) -> anyhow::Result<()> {
    for binding in bindings {
        validate_agent_key(&binding.agent)?;
        for group in &binding.groups {
            validate_group_name(group)?;
        }
    }
    let value = ApprovedBindings(bindings.to_vec());
    let raw = serde_json::to_string(&value).context("failed to serialize bindings")?;
    store
        .save(profile, &raw)
        .with_context(|| format!("failed to save the bindings of profile `{profile}`"))
}

fn validate_agent_key(agent: &str) -> anyhow::Result<()> {
    if agent.is_empty() || agent.chars().any(char::is_whitespace) {
        bail!("invalid agent key `{agent}`");
    }
    Ok(())
}

/// Предупреждение для stderr при недоступном хранилище связок (без него ворота доступа
/// закрыты). Отдельная функция, чтобы текст был один у `serve` и TUI.
pub fn load_bindings_warning(profile: &str, err: &anyhow::Error) -> String {
    format!(
        "cannot read the approved agents of profile `{profile}` ({err:#}); no agent is granted \
         access until the keychain works"
    )
}

/// Хранилище связок для удаления профиля (чистка одобрений перед секретами).
pub fn forget_store(bin: &str) -> anyhow::Result<crate::approval::policy::KeyringPolicyStore> {
    platform_policy_store(bin, AGENTS_KIND).map_err(|err| anyhow!(err))
}

/// Прочитанное для TUI: записи списка агентов со связкой к профилю.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEntry {
    pub key: String,
    pub record: AgentRecord,
    /// Группы агента на этом профиле; пусто — доступа нет.
    pub groups: Vec<String>,
}

/// Список агентов профиля для TUI: записи `agents.toml` плюс связанные без записи.
pub fn entries(
    registry: &AgentRegistry,
    store: &dyn PolicyStore,
    profile: &str,
) -> anyhow::Result<Vec<AgentEntry>> {
    let bindings = load_bindings_with(store, profile)?;
    let mut agents = registry.list()?;
    for binding in &bindings {
        agents
            .entry(binding.agent.clone())
            .or_insert_with(|| AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: true,
                first_seen: 0,
                last_seen: 0,
            });
    }
    Ok(agents
        .into_iter()
        .map(|(key, record)| AgentEntry {
            groups: bindings
                .iter()
                .find(|binding| binding.agent == key)
                .map(|binding| binding.groups.clone())
                .unwrap_or_default(),
            key,
            record,
        })
        .collect())
}

/// Опознанный агент подключился: записать в `agents.toml`, чтобы владелец увидел его в
/// TUI. Человеческий контекст (запуск из терминала) не пишется. Возвращает `true`, если
/// запись новая; сбой записи — не ошибка запуска, сервер сообщит сам.
pub fn record_agent(registry: &AgentRegistry, agent: &Identity, now: u64) -> bool {
    if !agent.known && super::agent::human_context(agent) {
        return false;
    }
    registry.record(agent, now).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::groups::DEFAULT_GROUP;
    use super::super::registry::AgentRegistry;
    use crate::approval::testing::{FakePresence, MemoryPolicyStore};

    use super::*;

    const BIN: &str = "test-mcp";

    fn registry(dir: &Path) -> AgentRegistry {
        AgentRegistry::in_dir(dir)
    }

    fn identity(key: &str, chain: &[&str]) -> Identity {
        Identity {
            key: key.into(),
            exe: None,
            known: !key.starts_with("unknown-"),
            chain: chain.iter().map(|token| (*token).to_owned()).collect(),
        }
    }

    fn binding(agent: &str, groups: &[&str]) -> Binding {
        Binding {
            agent: agent.into(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    #[test]
    fn bindings_need_approval_to_add_and_not_to_remove() {
        let store = MemoryPolicyStore::default();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            Vec::<Binding>::new()
        );

        let allow = FakePresence::new(true);
        save_bindings_with(
            &store,
            BIN,
            Some(&allow),
            "work",
            vec![binding("claude", &[DEFAULT_GROUP])],
        )
        .unwrap();
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow the agent claude to use this profile by the group `default` for test-mcp \
             profile \"work\""
        );
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("claude", &[DEFAULT_GROUP])]
        );

        // Те же связки — без запроса; новый агент — с запросом; отказ сохраняет прежних.
        let deny = FakePresence::new(false);
        save_bindings_with(
            &store,
            BIN,
            Some(&deny),
            "work",
            vec![binding("claude", &[DEFAULT_GROUP])],
        )
        .unwrap();
        assert!(
            save_bindings_with(
                &store,
                BIN,
                Some(&deny),
                "work",
                vec![binding("codex", &[DEFAULT_GROUP])]
            )
            .is_err()
        );
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("claude", &[DEFAULT_GROUP])]
        );

        // Отзыв — сужение, без запроса.
        save_bindings_with(&store, BIN, Some(&deny), "work", Vec::new()).unwrap();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            Vec::<Binding>::new()
        );
        // Единственный запрос — отклонённое добавление codex.
        assert_eq!(deny.asked.get(), 1);
    }

    #[test]
    fn a_new_group_is_a_widening_and_removal_is_not() {
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            BIN,
            None,
            "work",
            vec![binding("claude", &["strict"])],
        )
        .unwrap();

        // Новая группа может расширить доступ: запрос владельцу.
        let allow = FakePresence::new(true);
        save_bindings_with(
            &store,
            BIN,
            Some(&allow),
            "work",
            vec![binding("claude", &["strict", "wide"])],
        )
        .unwrap();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("claude", &["strict", "wide"])]
        );

        // Сужение набора групп — без запроса.
        let deny = FakePresence::new(false);
        save_bindings_with(
            &store,
            BIN,
            Some(&deny),
            "work",
            vec![binding("claude", &["strict"])],
        )
        .unwrap();
    }

    #[test]
    fn bindings_of_one_agent_are_merged_sorted_and_validated() {
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            BIN,
            None,
            "work",
            vec![
                binding("codex", &["default"]),
                binding("claude", &["default"]),
                binding("codex", &["default", "news"]),
            ],
        )
        .unwrap();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [
                binding("claude", &["default"]),
                // Связки одного агента слились, группы отсортированы.
                binding("codex", &["default", "news"]),
            ]
        );
        assert!(
            save_bindings_with(
                &store,
                BIN,
                None,
                "work",
                vec![binding("a b", &["default"])]
            )
            .is_err()
        );
        assert!(
            save_bindings_with(&store, BIN, None, "work", vec![binding("claude", &["a b"])])
                .is_err()
        );
    }

    #[test]
    fn bound_groups_find_the_agent() {
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            BIN,
            None,
            "work",
            vec![
                binding("claude", &["news", "all"]),
                binding("codex", &["all"]),
            ],
        )
        .unwrap();
        assert_eq!(
            bound_groups_with(&store, "work", "claude").unwrap(),
            ["all", "news"]
        );
        assert_eq!(bound_groups_with(&store, "work", "codex").unwrap(), ["all"]);
        assert!(bound_groups_with(&store, "work", "zed").unwrap().is_empty());
        assert!(
            bound_groups_with(&store, "empty", "claude")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn old_formats_are_read_and_new_format_is_written() {
        // Голый массив имён: группа default у всех.
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"["claude","codex"]"#.into());
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [
                binding("claude", &[DEFAULT_GROUP]),
                binding("codex", &[DEFAULT_GROUP])
            ]
        );
        // Связка с одной группой.
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"[{"agent":"zed","group":"news"}]"#.into());
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("zed", &["news"])]
        );
        // Новая запись пишется как агент и группы.
        save_bindings_with(
            &store,
            BIN,
            None,
            "work",
            vec![binding("claude", &["news", "all"])],
        )
        .unwrap();
        let raw = store.items.borrow().get("work").cloned().unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value[0]["agent"], "claude");
        assert_eq!(value[0]["groups"], serde_json::json!(["all", "news"]));
    }

    #[test]
    fn raw_rewrite_changes_only_the_shape() {
        // Миграция прежних версий: те же агенты, без одобрения — форма записи, не права.
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"["claude","codex"]"#.into());
        rewrite_bindings_raw(
            &store,
            "work",
            &[
                binding("claude", &[DEFAULT_GROUP]),
                binding("codex", &[DEFAULT_GROUP]),
            ],
        )
        .unwrap();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [
                binding("claude", &[DEFAULT_GROUP]),
                binding("codex", &[DEFAULT_GROUP])
            ]
        );
        assert!(rewrite_bindings_raw(&store, "work", &[binding("a b", &[DEFAULT_GROUP])]).is_err());
    }

    #[test]
    fn broken_grant_record_is_an_error() {
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), "not json".into());
        assert!(load_bindings_with(&store, "work").is_err());
    }

    #[test]
    fn entries_merge_the_registry_and_the_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry(dir.path());
        registry.record(&identity("claude", &["node"]), 1).unwrap();
        registry
            .record(&identity("unknown-bun", &["bun"]), 2)
            .unwrap();
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            BIN,
            None,
            "work",
            vec![
                binding("codex", &["news"]),
                binding("claude", &[DEFAULT_GROUP, "work"]),
            ],
        )
        .unwrap();

        let entries = entries(&registry, &store, "work").unwrap();
        let bound: Vec<(&str, Vec<&str>)> = entries
            .iter()
            .filter(|entry| !entry.groups.is_empty())
            .map(|entry| {
                (
                    entry.key.as_str(),
                    entry.groups.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            bound,
            [
                ("claude", vec![DEFAULT_GROUP, "work"]),
                ("codex", vec!["news"])
            ]
        );
        // Связанный без записи появился в списке; запись `unknown-bun` — тоже.
        let codex = entries.iter().find(|entry| entry.key == "codex").unwrap();
        assert_eq!(codex.record.first_seen, 0);
        assert!(entries.iter().any(|entry| entry.key == "unknown-bun"));
        let unknown = entries
            .iter()
            .find(|entry| entry.key == "unknown-bun")
            .unwrap();
        assert!(unknown.groups.is_empty());
    }

    #[test]
    fn widening_summary_lists_the_bindings() {
        let one = ApprovedBindings(vec![binding("claude", &["news"])]);
        assert_eq!(
            one.summary(),
            "the agent claude to use this profile by the group `news`"
        );
        let two = ApprovedBindings(vec![
            binding("claude", &["news"]),
            binding("codex", &["all", "work"]),
        ]);
        assert_eq!(
            two.summary(),
            "the agent claude to use this profile by the group `news` and the agent codex to \
             use this profile by the groups `all` and `work`"
        );
        let many = ApprovedBindings(vec![
            binding("a", &["g"]),
            binding("b", &["g"]),
            binding("c", &["g"]),
        ]);
        assert!(many.summary().contains("and 2 more"), "{}", many.summary());
        assert_eq!(
            ApprovedBindings::minimal().summary(),
            "no agents to use this profile"
        );
    }

    #[test]
    fn human_context_is_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry(dir.path());
        let mut human = identity("unknown-zsh", &["zsh"]);
        human.known = false;
        assert!(!record_agent(&registry, &human, 1));
        assert!(registry.list().unwrap().is_empty());
        let mut agent = identity("unknown-tool", &["wrapper"]);
        agent.known = false;
        assert!(record_agent(&registry, &agent, 1));
        assert!(registry.list().unwrap().contains_key("unknown-tool"));
        let known = identity("claude", &[]);
        assert!(record_agent(&registry, &known, 2));
        assert!(registry.list().unwrap().contains_key("claude"));
    }
}
