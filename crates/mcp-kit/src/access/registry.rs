//! Список агентов профиля (`agents.toml` рядом с `profiles.toml`): кто подключался.
//!
//! `serve` при старте дописывает туда опознанного агента ([`super::agent`]) или
//! неизвестного (ключ `unknown-…`), чтобы владелец увидел его в TUI и выдал права. Файл —
//! только наблюдение: правка файла прав ничего не даёт, источник прав — системное
//! хранилище ([`super::bindings`]).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow};
use serde::{Deserialize, Serialize};

use super::agent::Identity;

/// Имя файла со списком агентов в каталоге конфигурации, рядом с `profiles.toml`.
pub const AGENTS_FILE: &str = "agents.toml";

/// Одна запись списка. Поля с умолчаниями: запись от новой версии читается и старой.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    /// Путь исполняемого файла опознанного агента, иначе ближайшего родителя.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<PathBuf>,
    /// Имена процессов цепочки, от родителя вверх ([`Identity::chain`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<String>,
    /// Опознан известный клиент; у `unknown-…` — `false`.
    #[serde(default)]
    pub known: bool,
    /// Первый запуск: unix-время в секундах.
    #[serde(default)]
    pub first_seen: u64,
    /// Последний запуск: unix-время в секундах.
    #[serde(default)]
    pub last_seen: u64,
}

/// Содержимое `agents.toml`. Без `deny_unknown_fields`: поле от новой версии теряется
/// при перезаписи, но не ломает старую.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct AgentsDocument {
    agents: BTreeMap<String, AgentRecord>,
}

/// Файл списка агентов в каталоге конфигурации.
#[derive(Debug, Clone)]
pub struct AgentRegistry {
    path: PathBuf,
}

impl AgentRegistry {
    /// Файл списка в каталоге `dir`.
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self {
            path: dir.as_ref().join(AGENTS_FILE),
        }
    }

    fn read(&self) -> anyhow::Result<AgentsDocument> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AgentsDocument::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", self.path.display()));
            }
        };
        toml::from_str(&text).with_context(|| format!("failed to parse {}", self.path.display()))
    }

    fn write(&self, document: &AgentsDocument) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            super::create_private_dir(parent)?;
        }
        let text = toml::to_string_pretty(document).context("failed to serialize agents")?;
        let mut file = tempfile::Builder::new()
            .prefix(".agents.toml.")
            .suffix(".tmp")
            .tempfile_in(
                self.path
                    .parent()
                    .ok_or_else(|| anyhow!("{} has no parent directory", self.path.display()))?,
            )
            .with_context(|| format!("failed to create a file in {}", self.path.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.as_file().sync_all())
            .with_context(|| format!("failed to write {}", self.path.display()))?;
        file.persist(&self.path)
            .map_err(|err| err.error)
            .with_context(|| format!("failed to write {}", self.path.display()))?;
        Ok(())
    }

    /// Все записи по ключу агента. Сбой файла — ошибка: TUI покажет её, `serve` —
    /// предупредит и запишет только права.
    pub fn list(&self) -> anyhow::Result<BTreeMap<String, AgentRecord>> {
        Ok(self.read()?.agents)
    }

    /// Записывает подключение агента: новую запись или обновление `last_seen` и путей
    /// существующей (`first_seen` сохраняется). Возвращает `true`, если запись новая.
    pub fn record(&self, identity: &Identity, now: u64) -> anyhow::Result<bool> {
        let mut document = self.read()?;
        let added = !document.agents.contains_key(&identity.key);
        let entry = document
            .agents
            .entry(identity.key.clone())
            .or_insert_with(|| AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: identity.known,
                first_seen: now,
                last_seen: now,
            });
        entry.exe = identity.exe.clone();
        entry.chain = identity.chain.clone();
        entry.known = identity.known;
        entry.last_seen = now;
        self.write(&document)?;
        Ok(added)
    }

    /// Удаляет запись агента (TUI); `true`, если она была.
    pub fn forget(&self, key: &str) -> anyhow::Result<bool> {
        let mut document = self.read()?;
        let removed = document.agents.remove(key).is_some();
        if removed {
            self.write(&document)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(key: &str, chain: &[&str]) -> Identity {
        Identity {
            key: key.into(),
            exe: Some(PathBuf::from(format!("/usr/bin/{key}"))),
            known: !key.starts_with("unknown-"),
            chain: chain.iter().map(|token| (*token).to_owned()).collect(),
        }
    }

    #[test]
    fn record_adds_and_updates() {
        let dir = tempfile::tempdir().unwrap();
        let registry = AgentRegistry::in_dir(dir.path());
        assert!(registry.list().unwrap().is_empty());

        assert!(
            registry
                .record(&identity("claude", &["node"]), 100)
                .unwrap()
        );
        assert!(
            !registry
                .record(&identity("claude", &["node"]), 200)
                .unwrap()
        );
        let agents = registry.list().unwrap();
        let claude = &agents["claude"];
        assert_eq!(claude.first_seen, 100);
        assert_eq!(claude.last_seen, 200);
        assert!(claude.known);
        assert_eq!(claude.chain, ["node"]);

        assert!(
            registry
                .record(&identity("unknown-zsh", &["zsh"]), 300)
                .unwrap()
        );
        assert!(!registry.list().unwrap()["unknown-zsh"].known);
    }

    #[test]
    fn forget_removes_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let registry = AgentRegistry::in_dir(dir.path());
        registry.record(&identity("claude", &[]), 1).unwrap();
        assert!(registry.forget("claude").unwrap());
        assert!(!registry.forget("claude").unwrap());
        assert!(registry.list().unwrap().is_empty());
    }

    #[test]
    fn unknown_fields_are_kept_out_and_do_not_break_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AGENTS_FILE);
        std::fs::write(
            &path,
            "[agents.claude]\nknown = true\nfirst_seen = 1\nlast_seen = 2\nfuture_field = 3\n",
        )
        .unwrap();
        let registry = AgentRegistry::in_dir(dir.path());
        let agents = registry.list().unwrap();
        assert_eq!(agents["claude"].last_seen, 2);
    }

    /// Права файлов проверяются на unix; в Windows `tempfile` ставит свои.
    #[cfg(unix)]
    #[test]
    fn writes_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let registry = AgentRegistry::in_dir(dir.path());
        registry.record(&identity("claude", &[]), 1).unwrap();
        let path = dir.path().join(AGENTS_FILE);
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        // Файл читается только владельцем (0600).
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }
}
