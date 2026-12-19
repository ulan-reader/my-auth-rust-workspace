use std::fmt;

use serde::{Deserialize, Serialize};

/// Пароль или токен в теле запроса.
///
/// В JSON — обычная строка. Отличие от `String` — `{:?}` печатает `Secret([скрыто])`,
/// так что случайный `dbg!`/`tracing` не выведет значение в лог.
///
/// Почему не `secrecy::SecretString`: его нельзя сериализовать, а клиенту нужно
/// пароль отправить. Сервер сразу перекладывает значение в `SecretString`
/// (`.into()`, опция крейта `secrecy`) и дальше работает уже с ним.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Само значение — только там, где оно действительно нужно.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([скрыто])")
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[cfg(feature = "secrecy")]
impl From<Secret> for secrecy::SecretString {
    fn from(value: Secret) -> Self {
        secrecy::SecretString::from(value.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_a_plain_string_in_json_and_hidden_in_debug() {
        let s = Secret::new("hunter22");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"hunter22\"");
        assert_eq!(serde_json::from_str::<Secret>("\"hunter22\"").unwrap(), s);
        assert!(!format!("{s:?}").contains("hunter22"));
    }
}
