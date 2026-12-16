use crate::{Fault, Identity, Tx, api, random};
use ring::{aead, hmac};
use sqlx::Row;
use std::io;

pub(crate) struct Key(aead::LessSafeKey);

impl Key {
    pub fn configured() -> io::Result<Self> {
        let path = server_runtime::setting("EW_TOTP_KEY_FILE")?;
        Self::parse(&std::fs::read(path)?)
    }

    pub fn parse(file: &[u8]) -> io::Result<Self> {
        let invalid = || io::Error::other("Invalid TOTP encryption key");
        if file.len() != 65 || file[64] != b'\n' {
            return Err(invalid());
        }
        let mut bytes = [0; 32];
        for (pair, output) in file[..64].as_chunks::<2>().0.iter().zip(&mut bytes) {
            for digit in pair {
                *output = *output * 16
                    + match digit {
                        b'0'..=b'9' => digit - b'0',
                        b'a'..=b'f' => digit - b'a' + 10,
                        _ => return Err(invalid()),
                    };
            }
        }
        aead::UnboundKey::new(&aead::AES_256_GCM, &bytes)
            .map(|key| Self(aead::LessSafeKey::new(key)))
            .map_err(|_| invalid())
    }

    fn seal(&self, account: i64, secret: &[u8]) -> Result<Vec<u8>, Fault> {
        let nonce = random::<12>();
        let mut ciphertext = secret.to_vec();
        self.0
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(account.to_be_bytes()),
                &mut ciphertext,
            )
            .map_err(|_| Fault::Unavailable)?;
        Ok([&[1u8][..], &nonce, &ciphertext].concat())
    }

    fn open(&self, account: i64, sealed: &mut [u8]) -> Result<(), Fault> {
        if sealed.len() != 49 || sealed[0] != 1 {
            return Err(Fault::Unavailable);
        }
        let (header, bytes) = sealed.split_at_mut(13);
        let nonce =
            aead::Nonce::try_assume_unique_for_key(&header[1..]).map_err(|_| Fault::Unavailable)?;
        self.0
            .open_in_place(nonce, aead::Aad::from(account.to_be_bytes()), bytes)
            .map(|_| ())
            .map_err(|_| Fault::Unavailable)
    }
}

// RFC 4226 dynamic truncation. SHA-1 is used only for authenticator interoperability.
pub(super) fn code_at(secret: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mac = hmac::sign(&key, &step.to_be_bytes());
    let offset = usize::from(mac.as_ref()[19] & 15);
    let number =
        u32::from_be_bytes(mac.as_ref()[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

impl Identity {
    pub async fn enroll(
        &self,
        tx: &mut Tx<'_>,
        account: i64,
        token: &[u8],
    ) -> Result<api::TotpSetup, Fault> {
        let secret = random::<20>().to_vec();
        let expires_at_ms = sqlx::query_scalar(
            "INSERT INTO totp(account_id,sealed,enrollment_session,expires_at)
             VALUES($1,$2,$3,clock_timestamp()+interval '5 minutes')
             ON CONFLICT(account_id) DO UPDATE SET sealed=$2,enrollment_session=$3,expires_at=excluded.expires_at
             WHERE totp.last_step IS NULL RETURNING floor(extract(epoch FROM expires_at)*1000)::bigint"
        ).bind(account).bind(self.key.seal(account,&secret)?).bind(token)
            .fetch_optional(&mut **tx).await?.ok_or(Fault::Conflict)?;
        Ok(api::TotpSetup {
            secret,
            expires_at_ms,
        })
    }

    // Only the transaction holding the account lock may advance a step.
    pub async fn accept_code(
        &self,
        tx: &mut Tx<'_>,
        account: i64,
        code: &str,
        enrollment: Option<&[u8]>,
    ) -> Result<(), Fault> {
        let row = sqlx::query(
            "SELECT sealed,last_step,floor(extract(epoch FROM clock_timestamp())/30)::bigint AS step
             FROM totp WHERE account_id=$1 AND
             (($2::bytea IS NULL AND last_step IS NOT NULL) OR
              (enrollment_session=$2 AND expires_at>clock_timestamp())) FOR UPDATE"
        ).bind(account).bind(enrollment).fetch_optional(&mut **tx).await?.ok_or(Fault::Code)?;
        let mut sealed: Vec<u8> = row.try_get("sealed")?;
        self.key.open(account, &mut sealed)?;
        let last: Option<i64> = row.try_get("last_step")?;
        let step: i64 = row.try_get("step")?;
        let mut matched = None;
        for candidate in step - 1..=step + 1 {
            let expected = code_at(&sealed[13..33], candidate);
            if bool::from(subtle::ConstantTimeEq::ct_eq(
                expected.as_bytes(),
                code.as_bytes(),
            )) {
                matched = Some(candidate);
            }
        }
        let accepted = matched
            .filter(|n| last.is_none_or(|v| *n > v))
            .ok_or(Fault::Code)?;
        sqlx::query("UPDATE totp SET last_step=$2,enrollment_session=NULL,expires_at=NULL WHERE account_id=$1")
            .bind(account).bind(accepted).execute(&mut **tx).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_sha1_six_digits() {
        for (t, expected) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(code_at(b"12345678901234567890", t / 30), expected);
        }
    }

    #[test]
    fn sealed_seed_binds_owner_and_version() {
        let key = Key::parse(format!("{}\n", "ab".repeat(32)).as_bytes()).unwrap();
        let sealed = key.seal(42, &[9; 20]).unwrap();
        assert_eq!(key.open(43, &mut sealed.clone()), Err(Fault::Unavailable));
        for n in [0, 1, 13, 48] {
            let mut changed = sealed.clone();
            changed[n] ^= 1;
            assert_eq!(key.open(42, &mut changed), Err(Fault::Unavailable));
        }
        let mut valid = sealed;
        key.open(42, &mut valid).unwrap();
        assert_eq!(&valid[13..33], &[9; 20]);
        assert!(Key::parse(&[b'a'; 64]).is_err());
        assert!(Key::parse(format!("{}\n", "AA".repeat(32)).as_bytes()).is_err());
    }
}
