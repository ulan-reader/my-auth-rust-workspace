//! TOTP (RFC 6238: HMAC-SHA1, 30 секунд, 6 цифр — то, что понимают все
//! приложения-аутентификаторы) и шифрование секрета AES-256-GCM для хранения в БД.
//!
//! Ключ шифрования — 32 байта в base64 из конфига (`two_factor.encryption_key`),
//! не из БД: утечка дампа базы не даёт секретов TOTP.

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Nonce},
};
use auth_core::{AuthError, Result, ports::TotpCrypto};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha1::Sha1;

const STEP_SECS: i64 = 30;
const SECRET_BYTES: usize = 20;
const NONCE_BYTES: usize = 12;
const PREFIX: &str = "v1:";
/// Без похожих символов (0/o, 1/l/i) — резервный код переписывают с бумажки.
const BACKUP_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

pub struct AesTotpCrypto {
    /// `None` — ключ не задан, 2FA на сервере выключена.
    cipher: Option<Aes256Gcm>,
}

impl AesTotpCrypto {
    /// `key` — base64 от 32 случайных байт (`openssl rand -base64 32`).
    pub fn new(key: Option<&SecretString>) -> Result<Self> {
        let Some(key) = key else {
            return Ok(Self { cipher: None });
        };
        let bytes = STANDARD
            .decode(key.expose_secret().trim())
            .map_err(|_| AuthError::validation("two_factor.encryption_key: не base64"))?;
        let cipher = Aes256Gcm::new_from_slice(&bytes).map_err(|_| {
            AuthError::validation("two_factor.encryption_key: нужно ровно 32 байта")
        })?;
        Ok(Self {
            cipher: Some(cipher),
        })
    }

    fn cipher(&self) -> Result<&Aes256Gcm> {
        self.cipher
            .as_ref()
            .ok_or_else(|| internal("ключ шифрования 2FA не задан"))
    }
}

fn internal(msg: &str) -> AuthError {
    AuthError::internal(std::io::Error::other(msg.to_owned()))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(AuthError::internal)?;
    Ok(buf)
}

/// HOTP (RFC 4226), 6 цифр.
fn hotp(key: &[u8], counter: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC принимает ключ любой длины");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[offset]) & 0x7f) << 24
        | u32::from(h[offset + 1]) << 16
        | u32::from(h[offset + 2]) << 8
        | u32::from(h[offset + 3]);
    bin % 1_000_000
}

/// Сравнение без раннего выхода — время не выдаёт, сколько цифр совпало.
fn eq_ct(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl TotpCrypto for AesTotpCrypto {
    fn is_available(&self) -> bool {
        self.cipher.is_some()
    }

    fn generate_secret(&self) -> Result<SecretString> {
        Ok(SecretString::from(
            BASE32_NOPAD.encode(&random::<SECRET_BYTES>()?),
        ))
    }

    fn verify(&self, secret: &SecretString, code: &str, now: DateTime<Utc>) -> Option<i64> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let key = BASE32_NOPAD
            .decode(secret.expose_secret().as_bytes())
            .ok()?;
        let step = now.timestamp().div_euclid(STEP_SECS);
        // текущий шаг и соседние — часы телефона могут немного расходиться
        [step, step - 1, step + 1].into_iter().find(|&s| {
            s >= 0
                && eq_ct(
                    format!("{:06}", hotp(&key, s as u64)).as_bytes(),
                    code.as_bytes(),
                )
        })
    }

    fn encrypt(&self, secret: &SecretString) -> Result<String> {
        let nonce_bytes = random::<NONCE_BYTES>()?;
        let nonce: Nonce<Aes256Gcm> = nonce_bytes.into();
        let ciphertext = self
            .cipher()?
            .encrypt(&nonce, secret.expose_secret().as_bytes())
            .map_err(|_| internal("шифрование секрета 2FA"))?;
        let mut out = nonce_bytes.to_vec();
        out.extend_from_slice(&ciphertext);
        Ok(format!("{PREFIX}{}", STANDARD.encode(out)))
    }

    fn decrypt(&self, encrypted: &str) -> Result<SecretString> {
        let raw = encrypted
            .strip_prefix(PREFIX)
            .and_then(|b| STANDARD.decode(b).ok())
            .filter(|raw| raw.len() > NONCE_BYTES)
            .ok_or_else(|| internal("секрет 2FA в БД повреждён"))?;
        let (nonce_bytes, ciphertext) = raw.split_at(NONCE_BYTES);
        let nonce_arr: [u8; NONCE_BYTES] = nonce_bytes.try_into().expect("длина проверена");
        let nonce: Nonce<Aes256Gcm> = nonce_arr.into();
        let plain = self
            .cipher()?
            .decrypt(&nonce, ciphertext)
            // другой ключ в конфиге или подмена данных в БД
            .map_err(|_| internal("не удалось расшифровать секрет 2FA — сменился ключ?"))?;
        String::from_utf8(plain)
            .map(SecretString::from)
            .map_err(|_| internal("секрет 2FA не UTF-8"))
    }

    fn backup_code(&self) -> Result<SecretString> {
        let mut code = String::with_capacity(9);
        while code.len() < 9 {
            for b in random::<16>()? {
                // отбрасываем «хвост», чтобы символы выпадали равновероятно
                let limit = 256 - 256 % BACKUP_ALPHABET.len();
                if (b as usize) < limit && code.len() < 9 {
                    if code.len() == 4 {
                        code.push('-');
                    }
                    code.push(BACKUP_ALPHABET[b as usize % BACKUP_ALPHABET.len()] as char);
                }
            }
        }
        Ok(SecretString::from(code))
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn crypto() -> AesTotpCrypto {
        let key = SecretString::from(STANDARD.encode([7u8; 32]));
        AesTotpCrypto::new(Some(&key)).unwrap()
    }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238, SHA1, секрет ASCII "12345678901234567890" (последние 6 цифр)
        let key = b"12345678901234567890";
        assert_eq!(hotp(key, 59 / 30), 287_082);
        assert_eq!(hotp(key, 1_111_111_109 / 30), 81_804);
        assert_eq!(hotp(key, 1_234_567_890 / 30), 5_924);

        let secret = SecretString::from(BASE32_NOPAD.encode(key));
        let at = Utc.timestamp_opt(1_111_111_109, 0).unwrap();
        let c = crypto();
        assert_eq!(c.verify(&secret, "081804", at), Some(1_111_111_109 / 30));
        // соседний шаг тоже принимается, дальний — нет
        let later = at + chrono::TimeDelta::try_seconds(30).unwrap();
        assert!(c.verify(&secret, "081804", later).is_some());
        let much_later = at + chrono::TimeDelta::try_seconds(120).unwrap();
        assert!(c.verify(&secret, "081804", much_later).is_none());
        assert!(c.verify(&secret, "81804", at).is_none());
    }

    #[test]
    fn encrypt_roundtrip_and_wrong_key() {
        let c = crypto();
        let secret = c.generate_secret().unwrap();
        let enc = c.encrypt(&secret).unwrap();
        assert_ne!(enc, c.encrypt(&secret).unwrap(), "nonce каждый раз новый");
        assert_eq!(
            c.decrypt(&enc).unwrap().expose_secret(),
            secret.expose_secret()
        );

        let other =
            AesTotpCrypto::new(Some(&SecretString::from(STANDARD.encode([9u8; 32])))).unwrap();
        assert!(other.decrypt(&enc).is_err());
        assert!(!AesTotpCrypto::new(None).unwrap().is_available());
        assert!(AesTotpCrypto::new(Some(&SecretString::from("c2hvcnQ="))).is_err());
    }

    #[test]
    fn backup_code_format() {
        let code = crypto().backup_code().unwrap();
        let code = code.expose_secret();
        assert_eq!(code.len(), 9);
        assert_eq!(&code[4..5], "-");
        assert!(
            code.bytes()
                .filter(|&b| b != b'-')
                .all(|b| BACKUP_ALPHABET.contains(&b))
        );
    }
}
