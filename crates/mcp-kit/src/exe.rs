//! Путь к своему бинарнику, который переживает обновление через Homebrew.
//!
//! Homebrew ставит бинарник в `<префикс>/Cellar/<формула>/<версия>/bin`, а в
//! `<префикс>/bin` и `<префикс>/opt/<формула>` кладёт ссылки, которые при обновлении
//! переводит на новую версию. Старую версию он потом удаляет. На macOS
//! [`std::env::current_exe`] возвращает путь запуска, обычно ссылку. В Linux это
//! `/proc/self/exe`, то есть путь внутри `Cellar`: записанный в MCP-клиент, он перестаёт
//! работать после обновления.

use std::io;
use std::path::{Path, PathBuf};

/// Путь к своему бинарнику для записи в MCP-клиенте и для команд, которые показываются
/// пользователю или агенту.
///
/// Для запуска самого себя берите [`std::env::current_exe`]: после обновления ссылка
/// ведёт уже на другую версию.
pub fn registration_path() -> io::Result<PathBuf> {
    std::env::current_exe().map(|exe| stable_path(&exe))
}

/// Заменяет путь внутри `Cellar` ссылкой Homebrew. Если это не `Cellar` или ни одна ссылка
/// не ведёт на этот же файл, путь не меняется: в запись не должен попасть другой бинарник.
fn stable_path(exe: &Path) -> PathBuf {
    let Ok(target) = exe.canonicalize() else {
        return exe.to_path_buf();
    };
    homebrew_links(exe)
        .into_iter()
        .flatten()
        .find(|link| link.canonicalize().is_ok_and(|path| path == target))
        .unwrap_or_else(|| exe.to_path_buf())
}

/// Ссылки Homebrew на `<префикс>/Cellar/<формула>/<версия>/bin/<файл>`: сначала
/// `<префикс>/bin`, затем `<префикс>/opt/<формула>/bin` (есть и без `brew link`).
fn homebrew_links(exe: &Path) -> Option<[PathBuf; 2]> {
    let file = exe.file_name()?;
    let bin = exe.parent().filter(|dir| dir.ends_with("bin"))?;
    let formula = bin.parent()?.parent()?;
    let cellar = formula.parent().filter(|dir| dir.ends_with("Cellar"))?;
    let prefix = cellar.parent()?;
    Some([
        prefix.join("bin").join(file),
        prefix
            .join("opt")
            .join(formula.file_name()?)
            .join("bin")
            .join(file),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_paths_have_no_links() {
        for path in [
            "/usr/local/bin/demo-mcp",
            "/home/user/.local/bin/demo-mcp",
            "/opt/Cellar/demo-mcp",
            "/opt/Cellar/demo-mcp/1.0.0/libexec/demo-mcp",
            "/opt/NotCellar/demo-mcp/1.0.0/bin/demo-mcp",
            "demo-mcp",
        ] {
            assert_eq!(homebrew_links(Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn a_missing_file_keeps_its_path() {
        let path = Path::new("/nonexistent/Cellar/demo-mcp/1.0.0/bin/demo-mcp");
        assert_eq!(stable_path(path), path);
    }

    #[cfg(unix)]
    mod links {
        use std::fs;
        use std::os::unix::fs::symlink;

        use super::*;

        /// Префикс Homebrew с двумя установленными версиями, без ссылок.
        fn prefix() -> (tempfile::TempDir, PathBuf, PathBuf) {
            let dir = tempfile::tempdir().unwrap();
            let [old, new] = ["1.0.0", "1.1.0"].map(|version| {
                let bin = dir.path().join("Cellar/demo-mcp").join(version).join("bin");
                fs::create_dir_all(&bin).unwrap();
                let exe = bin.join("demo-mcp");
                fs::write(&exe, version).unwrap();
                exe
            });
            fs::create_dir_all(dir.path().join("bin")).unwrap();
            fs::create_dir_all(dir.path().join("opt")).unwrap();
            (dir, old, new)
        }

        #[test]
        fn the_bin_link_is_used_and_survives_an_upgrade() {
            let (dir, old, new) = prefix();
            let link = dir.path().join("bin/demo-mcp");
            symlink("../Cellar/demo-mcp/1.0.0/bin/demo-mcp", &link).unwrap();
            symlink("../Cellar/demo-mcp/1.0.0", dir.path().join("opt/demo-mcp")).unwrap();
            assert_eq!(stable_path(&old), link);

            // Обновление: ссылка ведёт на новую версию, старая удалена.
            fs::remove_file(&link).unwrap();
            symlink("../Cellar/demo-mcp/1.1.0/bin/demo-mcp", &link).unwrap();
            fs::remove_dir_all(dir.path().join("Cellar/demo-mcp/1.0.0")).unwrap();
            assert_eq!(fs::read_to_string(&link).unwrap(), "1.1.0");
            assert_eq!(stable_path(&new), link);
        }

        #[test]
        fn the_opt_link_is_used_without_the_bin_link() {
            let (dir, old, _) = prefix();
            symlink("../Cellar/demo-mcp/1.0.0", dir.path().join("opt/demo-mcp")).unwrap();
            assert_eq!(
                stable_path(&old),
                dir.path().join("opt/demo-mcp/bin/demo-mcp")
            );
        }

        #[test]
        fn links_to_another_binary_are_not_used() {
            let (dir, old, _) = prefix();
            assert_eq!(stable_path(&old), old);

            symlink(
                "../Cellar/demo-mcp/1.1.0/bin/demo-mcp",
                dir.path().join("bin/demo-mcp"),
            )
            .unwrap();
            symlink("../Cellar/demo-mcp/1.1.0", dir.path().join("opt/demo-mcp")).unwrap();
            assert_eq!(stable_path(&old), old);
        }

        #[test]
        fn a_link_outside_the_cellar_stays() {
            let (dir, old, _) = prefix();
            let link = dir.path().join("bin/demo-mcp");
            symlink(&old, &link).unwrap();
            assert_eq!(stable_path(&link), link);
        }
    }
}
