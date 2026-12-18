//! Одобрение прав на macOS: Keychain и LocalAuthentication.

use std::sync::mpsc;
use std::time::Duration;

use robius_authentication::{
    AndroidText, BiometricStrength, Context, Error as AuthError, PolicyBuilder, Text, WindowsText,
};

use super::policy::{KeyringPolicyStore, PolicyStore};
use super::{ApprovalError, ApprovalStore, Presence};
use crate::access::ProfileAccess;

/// Сколько ждать ответа на системный запрос. Пользователь может отойти от компьютера;
/// дольше ждать незачем, а бесконечное ожидание повесило бы TUI.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);

/// Одобренные права в Keychain: сервис `<бинарник>.access`, учётная запись — профиль,
/// значение — права в JSON. Запись та же, что и до появления [`super::policy`]: общее с
/// политикой только чтение и запись элемента Keychain.
#[derive(Debug, Clone)]
pub struct KeychainApprovalStore {
    inner: KeyringPolicyStore,
}

impl KeychainApprovalStore {
    /// Хранилище одобрений бинарника `bin`.
    pub fn new(bin: &str) -> Self {
        Self {
            inner: KeyringPolicyStore::with_service(format!("{bin}.access")),
        }
    }

    /// Имя сервиса в Keychain (для `ui` и документации).
    pub fn service(&self) -> &str {
        self.inner.service()
    }
}

impl ApprovalStore for KeychainApprovalStore {
    fn load(&self, profile: &str) -> Result<Option<ProfileAccess>, ApprovalError> {
        match self.inner.load(profile)? {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|err| ApprovalError::Malformed(err.to_string())),
            None => Ok(None),
        }
    }

    fn save(&self, profile: &str, access: &ProfileAccess) -> Result<(), ApprovalError> {
        let json =
            serde_json::to_string(access).map_err(|err| ApprovalError::Store(err.to_string()))?;
        self.inner.save(profile, &json)
    }

    fn remove(&self, profile: &str) -> Result<(), ApprovalError> {
        self.inner.remove(profile)
    }
}

/// Подтверждение через LocalAuthentication: Touch ID, Apple Watch или пароль пользователя
/// macOS (`LAPolicy::DeviceOwnerAuthentication`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalAuthPresence;

impl Presence for LocalAuthPresence {
    fn confirm(&self, reason: &str) -> Result<(), ApprovalError> {
        if reason.is_empty() {
            return Err(ApprovalError::Unavailable("empty prompt".into()));
        }
        let policy = PolicyBuilder::new()
            .biometrics(Some(BiometricStrength::Strong))
            .password(true)
            .build()
            .ok_or_else(|| ApprovalError::Unavailable("no authentication policy".into()))?;
        // Тексты для Android и Windows библиотека требует, но на macOS не использует.
        let windows = WindowsText::new("", "")
            .ok_or_else(|| ApprovalError::Unavailable("invalid prompt".into()))?;
        let text = Text {
            android: AndroidText {
                title: "",
                subtitle: None,
                description: None,
            },
            apple: reason,
            windows,
        };
        let (tx, rx) = mpsc::channel();
        Context::new(())
            .authenticate(text, &policy, move |result| {
                let _ = tx.send(result);
            })
            .map_err(auth_error)?;
        match rx.recv_timeout(PROMPT_TIMEOUT) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(auth_error(err)),
            Err(_) => Err(ApprovalError::Denied("no answer to the prompt".into())),
        }
    }
}

fn auth_error(err: AuthError) -> ApprovalError {
    match err {
        AuthError::UserCanceled | AuthError::Authentication | AuthError::Exhausted => {
            ApprovalError::Denied(format!("{err:?}"))
        }
        other => ApprovalError::Unavailable(format!("{other:?}")),
    }
}
