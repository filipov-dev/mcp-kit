//! Общие части MCP-серверов filipov-dev.
//!
//! - [`access`] — права профиля и агентский доступ: опознание подключившегося агента
//!   (`access::agent`), списки агентов и связок (`access::registry`, `access::bindings`),
//!   группы правил (`access::groups`), ворота без выданных прав (`access::gate`).
//! - [`approval`] — одобрение прав владельцем на macOS (Keychain, Touch ID или пароль);
//!   [`approval::policy`] — одобрение политики сервиса, которая целиком лежит в системном
//!   хранилище.
//! - [`call`] — вызов инструментов сервера из консоли.
//! - [`exe`] — путь к своему бинарнику для записи в MCP-клиенте.
//! - [`settings`] — настройки профиля, которые меняет `ui`.
//! - [`http`] — файл настроек HTTP-сервера и токены доступа клиентов.
//! - [`removed`] — удалённые флаги: подсказка вместо отказа разбора аргументов.
//! - [`registrations`] — где сервер зарегистрирован в Claude Code и Codex.
//! - [`replacement`] — можно ли заменить запись Claude Code, ничего не потеряв.
//! - [`tui`] — TUI профилей (`<бинарник> ui`).

pub mod access;
pub mod approval;
pub mod call;
pub mod exe;
pub mod http;
pub mod registrations;
pub mod removed;
pub mod replacement;
pub mod settings;
pub mod tui;

pub use access::{AccessError, AccessLevel, GRANT_ON, ProfileAccess};
pub use approval::{ApprovalState, Verified, resolve, verify};
pub use settings::{Limits, ProfileConfig};
