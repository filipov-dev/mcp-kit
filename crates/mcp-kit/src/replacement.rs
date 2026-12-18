//! Можно ли заменить запись Claude Code, ничего не потеряв.
//!
//! `claude mcp add` не меняет готовую запись: `connect` удаляет её и добавляет новую. Значения
//! переменных окружения [`registrations`] не читает, поэтому перенести их в новую запись
//! нельзя. Проверяйте запись до любых изменений и до первого вызова `claude`.

use std::path::{Path, PathBuf};

use crate::registrations::{self, Client, ConfigPaths, Registration, ServerIdentity};

/// Область записи Claude Code (`claude mcp add --scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaudeScope {
    User,
    Project,
    Local,
}

/// Новая запись.
#[derive(Debug, Clone, Copy)]
pub struct NewEntry<'a> {
    pub scope: ClaudeScope,
    pub name: &'a str,
    pub command: &'a Path,
    pub args: &'a [String],
}

/// Что будет с прежней записью.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replacement {
    /// Своей записи с этим именем в этой области нет, или замена ничего не потеряет.
    Allowed,
    /// Запись уже запускает эту команду с этими аргументами: менять нечего.
    UpToDate,
    /// Новая запись потеряет переменные окружения с этими именами.
    LosesEnv(Vec<String>),
}

/// Проверяет, что будет с записью своего бинарника, если заменить её на `new`.
///
/// Переменная с именем профиля не считается потерей: новая запись задаёт профиль аргументом.
/// Читается только файл нужной области; каталог проекта — тот, где лежит
/// [`ConfigPaths::project_mcp_json`]. Если файл есть, но не прочитан или не разобран,
/// переменных в нём не видно, поэтому это ошибка (путь и причина).
pub fn check(
    paths: &ConfigPaths,
    id: &ServerIdentity<'_>,
    new: NewEntry<'_>,
) -> Result<Replacement, String> {
    let mut file = ConfigPaths::default();
    let mut local = None;
    match new.scope {
        ClaudeScope::User => file.claude_json.clone_from(&paths.claude_json),
        ClaudeScope::Project => file.project_mcp_json.clone_from(&paths.project_mcp_json),
        ClaudeScope::Local => {
            let cwd = paths.project_mcp_json.as_deref().and_then(Path::parent);
            local = Some(local_project(
                cwd.ok_or("the project directory is unknown")?,
            ));
            file.claude_json.clone_from(&paths.claude_json);
        }
    }
    let found = registrations::find(&file, id);
    if !found.problems.is_empty() {
        return Err(found.problems.join("; "));
    }
    let entry = found.registrations.iter().find(|entry| {
        entry.client == Client::ClaudeCode
            && entry.name == new.name
            && match (&entry.scope, &local) {
                (registrations::Scope::User, _) => new.scope == ClaudeScope::User,
                (registrations::Scope::Project(_), _) => new.scope == ClaudeScope::Project,
                (registrations::Scope::Local(dir), Some(project)) => same_dir(dir, project),
                (registrations::Scope::Local(_), None) => false,
            }
    });
    Ok(entry.map_or(Replacement::Allowed, |entry| {
        compare(entry, &new, id.profile_env)
    }))
}

fn compare(entry: &Registration, new: &NewEntry<'_>, profile_env: &str) -> Replacement {
    if entry.command == new.command && entry.args == new.args {
        return Replacement::UpToDate;
    }
    let lost: Vec<String> = entry
        .env_names
        .iter()
        .filter(|name| *name != profile_env)
        .cloned()
        .collect();
    if lost.is_empty() {
        Replacement::Allowed
    } else {
        Replacement::LosesEnv(lost)
    }
}

/// Каталог, под которым Claude Code хранит записи `local`: корень репозитория git (у
/// дополнительного worktree — основного), а без репозитория — текущий каталог.
fn local_project(cwd: &Path) -> PathBuf {
    let Some(root) = cwd.ancestors().find(|dir| dir.join(".git").exists()) else {
        return cwd.to_path_buf();
    };
    main_worktree(root).unwrap_or_else(|| root.to_path_buf())
}

/// Основной каталог репозитория для дополнительного worktree: там `.git` — файл со строкой
/// `gitdir: <основной>/.git/worktrees/<имя>`. Для остальных каталогов — `None`.
fn main_worktree(root: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(root.join(".git")).ok()?;
    let git_dir = root.join(text.strip_prefix("gitdir:")?.trim());
    let worktrees = git_dir.parent().filter(|dir| dir.ends_with("worktrees"))?;
    let common = worktrees.parent()?;
    // У bare-репозитория рабочего каталога нет: Claude Code берёт его самого.
    let main = if common.ends_with(".git") {
        common.parent()?
    } else {
        common
    };
    Some(main.to_path_buf())
}

/// Один ли это каталог: пути могут отличаться ссылками, `..` и записью пути в Windows.
fn same_dir(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::{Value, json};

    use super::*;

    const ID: ServerIdentity<'static> = ServerIdentity {
        exe_stem: "x-mcp",
        default_profile: "default",
        profile_env: "X_MCP_PROFILE",
    };
    const OLD: &str = "/old/x-mcp";
    const NEW: &str = "/new/x-mcp";
    const SCOPES: [ClaudeScope; 3] = [ClaudeScope::User, ClaudeScope::Project, ClaudeScope::Local];

    fn paths(dir: &Path) -> ConfigPaths {
        ConfigPaths {
            claude_json: Some(dir.join("claude.json")),
            project_mcp_json: Some(dir.join(".mcp.json")),
            codex_config: None,
        }
    }

    fn run(paths: &ConfigPaths, scope: ClaudeScope, name: &str) -> Result<Replacement, String> {
        let new = NewEntry {
            scope,
            name,
            command: Path::new(NEW),
            args: &registrations::serve_args("work"),
        };
        check(paths, &ID, new)
    }

    fn servers(command: &str, env: &Value) -> Value {
        json!({"mcpServers": {"x": {
            "command": command, "args": ["serve", "--profile", "work"], "env": env
        }}})
    }

    /// Записывает `servers` туда, где Claude Code хранит записи области `scope`.
    fn write(paths: &ConfigPaths, scope: ClaudeScope, project: &Path, servers: &Value) {
        let (path, config) = match scope {
            ClaudeScope::User => (&paths.claude_json, servers.clone()),
            ClaudeScope::Project => (&paths.project_mcp_json, servers.clone()),
            ClaudeScope::Local => (
                &paths.claude_json,
                json!({"projects": {project.to_str().unwrap(): servers}}),
            ),
        };
        fs::write(path.as_ref().unwrap(), config.to_string()).unwrap();
    }

    #[test]
    fn only_the_entry_of_the_same_scope_and_name_counts() {
        let env = json!({"HTTPS_PROXY": "s3cr3t", "X_MCP_PROFILE": "work"});
        for scope in SCOPES {
            let dir = tempfile::tempdir().unwrap();
            let paths = paths(dir.path());
            assert_eq!(run(&paths, scope, "x"), Ok(Replacement::Allowed));

            write(&paths, scope, dir.path(), &servers(OLD, &env));
            for other in SCOPES {
                let expected = if other == scope {
                    Replacement::LosesEnv(vec!["HTTPS_PROXY".to_owned()])
                } else {
                    Replacement::Allowed
                };
                assert_eq!(run(&paths, other, "x"), Ok(expected), "{scope:?} {other:?}");
            }
            assert_eq!(run(&paths, scope, "y"), Ok(Replacement::Allowed));

            // Та же команда: заменять нечего, и переменные останутся.
            write(&paths, scope, dir.path(), &servers(NEW, &env));
            assert_eq!(run(&paths, scope, "x"), Ok(Replacement::UpToDate));
        }
    }

    #[test]
    fn nothing_is_lost_without_own_variables() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        for (command, env) in [
            (OLD, json!({})),
            // Профиль новая запись задаёт аргументом.
            (OLD, json!({"X_MCP_PROFILE": "work"})),
            // Чужую запись заменяют только с согласия, её переменные не нужны.
            ("npx", json!({"TOKEN": "s3cr3t"})),
        ] {
            let config = servers(command, &env);
            write(&paths, ClaudeScope::User, dir.path(), &config);
            assert_eq!(
                run(&paths, ClaudeScope::User, "x"),
                Ok(Replacement::Allowed),
                "{command} {env}"
            );
        }
    }

    #[test]
    fn an_unreadable_file_of_the_scope_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = paths(dir.path());
        fs::write(paths.claude_json.as_ref().unwrap(), "{").unwrap();
        for scope in [ClaudeScope::User, ClaudeScope::Local] {
            let err = run(&paths, scope, "x").unwrap_err();
            assert!(err.contains("claude.json"), "{err}");
        }
        assert_eq!(
            run(&paths, ClaudeScope::Project, "x"),
            Ok(Replacement::Allowed)
        );

        // Без каталога проекта записи `local` не найти.
        paths.project_mcp_json = None;
        assert!(run(&paths, ClaudeScope::Local, "x").is_err());
    }

    #[test]
    fn local_entries_belong_to_the_repository() {
        let dir = tempfile::tempdir().unwrap();
        let [main, worktree, module] = ["main", "worktree", "main/module"].map(|name| {
            let path = dir.path().join(name);
            fs::create_dir_all(path.join("src")).unwrap();
            path
        });
        fs::create_dir_all(main.join(".git/worktrees/w")).unwrap();
        assert_eq!(local_project(&main.join("src")), main);
        assert_eq!(local_project(&worktree), worktree);

        // Дополнительный worktree: записи хранятся под основным каталогом.
        for git_dir in [
            main.join(".git/worktrees/w"),
            PathBuf::from("../main/.git/worktrees/w"),
        ] {
            let link = format!("gitdir: {}\n", git_dir.display());
            fs::write(worktree.join(".git"), link).unwrap();
            let project = local_project(&worktree.join("src"));
            assert!(same_dir(&project, &main), "{}", project.display());
            assert!(!same_dir(&project, &worktree));
        }
        // Подмодуль — отдельный репозиторий.
        fs::write(module.join(".git"), "gitdir: ../.git/modules/module\n").unwrap();
        assert_eq!(local_project(&module.join("src")), module);

        let paths = paths(&worktree.join("src"));
        let config = servers(OLD, &json!({"RUST_LOG": "info"}));
        write(&paths, ClaudeScope::Local, &main, &config);
        assert_eq!(
            run(&paths, ClaudeScope::Local, "x"),
            Ok(Replacement::LosesEnv(vec!["RUST_LOG".to_owned()]))
        );
        // Запись другого репозитория не мешает.
        write(&paths, ClaudeScope::Local, &module, &config);
        assert_eq!(
            run(&paths, ClaudeScope::Local, "x"),
            Ok(Replacement::Allowed)
        );
    }
}
