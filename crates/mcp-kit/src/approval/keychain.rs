//! Записи одобрений в Keychain (macOS) без системных окон.
//!
//! Запись, которую создал наш бинарник, он читает без окна. Запись, которую создала другая
//! программа (даже с нашим бинарником в списке доверенных: `security add-generic-password
//! -T`), macOS отдаёт ему только после окна «… хочет получить доступ к ключу» с паролем
//! связки ключей. Окно выглядит как обычный запрос самого сервера к своей записи, и
//! владелец мог бы разрешить его, приняв подложенное одобрение. Поэтому все операции здесь
//! идут с запретом окон Keychain: запись, которую нельзя прочитать молча, — ошибка
//! ([`ApprovalError::Store`]), и одобрение не действует.
//!
//! Перезаписать чужую запись без окна тоже нельзя (macOS просит пароль связки, чтобы
//! изменить её права доступа), а удалить можно. Поэтому сохранение — удаление и создание
//! заново: так `ui` заменяет подложенную или нечитаемую запись своей. Удаление чужой
//! программой само по себе только понижает права до чтения.
//!
//! `keyring` для этого не годится: перед удалением он читает значение записи, а у чужой
//! записи это и есть окно.

use std::sync::{Mutex, PoisonError};

use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords;

use super::ApprovalError;

/// `errSecItemNotFound`: записи нет.
const ITEM_NOT_FOUND: i32 = -25300;
/// `errSecAuthFailed`: так Keychain отвечает на чтение чужой записи при запрещённых окнах.
const AUTH_FAILED: i32 = -25293;
/// `errSecInteractionNotAllowed`: операции нужно окно (например, связка заблокирована).
const INTERACTION_NOT_ALLOWED: i32 = -25308;

/// Запрет окон — настройка всего процесса, а не потока. Операции идут по одной, чтобы
/// завершение одной не включило окна посреди другой.
static NO_UI: Mutex<()> = Mutex::new(());

/// Выполняет `op` с запрещёнными окнами Keychain.
fn without_ui<T>(op: impl FnOnce() -> Result<T, ApprovalError>) -> Result<T, ApprovalError> {
    let _serial = NO_UI.lock().unwrap_or_else(PoisonError::into_inner);
    // Пока жив `_lock`, окна запрещены; при его удалении они снова разрешены.
    let _lock = SecKeychain::disable_user_interaction()
        .map_err(|err| ApprovalError::Store(describe(err.code())))?;
    op()
}

/// Значение записи `service`/`account`; `None`, если записи нет.
pub(super) fn load(service: &str, account: &str) -> Result<Option<String>, ApprovalError> {
    without_ui(|| match passwords::get_generic_password(service, account) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| ApprovalError::Store("the keychain item is not UTF-8".into())),
        Err(err) if err.code() == ITEM_NOT_FOUND => Ok(None),
        Err(err) => Err(ApprovalError::Store(describe(err.code()))),
    })
}

/// Сохраняет значение: удаляет старую запись (свою или чужую) и создаёт свою.
pub(super) fn save(service: &str, account: &str, value: &str) -> Result<(), ApprovalError> {
    without_ui(|| {
        delete(service, account)?;
        passwords::set_generic_password(service, account, value.as_bytes())
            .map_err(|err| ApprovalError::Store(describe(err.code())))
    })
}

/// Удаляет запись; отсутствие записи — не ошибка.
pub(super) fn remove(service: &str, account: &str) -> Result<(), ApprovalError> {
    without_ui(|| delete(service, account))
}

fn delete(service: &str, account: &str) -> Result<(), ApprovalError> {
    match passwords::delete_generic_password(service, account) {
        Ok(()) => Ok(()),
        Err(err) if err.code() == ITEM_NOT_FOUND => Ok(()),
        Err(err) => Err(ApprovalError::Store(describe(err.code()))),
    }
}

/// Текст ошибки для пользователя CLI.
fn describe(code: i32) -> String {
    match code {
        AUTH_FAILED | INTERACTION_NOT_ALLOWED => format!(
            "the keychain item can be used only after a keychain prompt, and this program \
             does not show such prompts: the item was created or changed by another program, \
             or the keychain is locked (OSStatus {code})"
        ),
        _ => format!("keychain error (OSStatus {code})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_are_explained() {
        for code in [AUTH_FAILED, INTERACTION_NOT_ALLOWED] {
            let text = describe(code);
            assert!(text.contains("another program"), "{text}");
            assert!(text.contains(&code.to_string()), "{text}");
        }
        assert_eq!(describe(-25291), "keychain error (OSStatus -25291)");
    }
}
