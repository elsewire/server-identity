use crate::{
    Fault, Identity, Outcome, PgRow, Reply, Tx, api, constraint, credentials, random, validation,
};
use api::{
    AuthBegin, AuthChallenge, AuthFinish, AuthPurpose as Purpose, ResetTarget,
    auth_request::Action, auth_result::Step,
};
use prost::Message;
use ring::signature;
use sha2::{Digest, Sha256};
use sqlx::Row;

pub fn result(step: Step) -> Outcome {
    Outcome::Auth(api::AuthResult { step: Some(step) })
}

pub async fn lock(tx: &mut Tx<'_>, account: i64) -> Result<PgRow, Fault> {
    sqlx::query("SELECT id,username,display_name,bio,revision,user_handle,account_key FROM accounts WHERE ordinary_id=$1 FOR UPDATE")
        .bind(account).fetch_optional(&mut **tx).await?.ok_or(Fault::Credentials)
}

pub async fn has_totp(tx: &mut Tx<'_>, account: i64) -> Result<bool, Fault> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM totp WHERE account_id=$1 AND last_step IS NOT NULL)",
    )
    .bind(account)
    .fetch_one(&mut **tx)
    .await?)
}

fn primary(purpose: Purpose) -> bool {
    matches!(
        purpose,
        Purpose::KeySignup | Purpose::KeyLogin | Purpose::PasswordLogin | Purpose::PasskeyLogin
    )
}

fn validate(input: &AuthBegin) -> Result<Purpose, Fault> {
    use Purpose::*;
    let purpose = Purpose::try_from(input.purpose).map_err(|_| Fault::Invalid)?;
    let reset = ResetTarget::try_from(input.reset).map_err(|_| Fault::Invalid)?;
    if input.request_id.len() != 16
        || input.device_key.len() != 65
        || input.device_key[0] != 4
        || purpose == Unspecified
    {
        return Err(Fault::Invalid);
    }
    let recovery = matches!(purpose, RecoveryStart | RecoveryCancel | RecoveryFinish);
    let account_key = matches!(purpose, KeySignup | KeyLogin)
        || purpose == RecoveryFinish && reset == ResetTarget::Key;
    let target = matches!(purpose, DeviceRevoke | RecoveryCancel | RecoveryFinish);
    if recovery == (reset == ResetTarget::Unspecified)
        || input.account_key.len() != if account_key { 32 } else { 0 }
        || input.target_id.len() != if target { 16 } else { 0 }
    {
        return Err(Fault::Invalid);
    }
    if purpose == KeySignup {
        validation::username(&input.username)?;
        validation::profile(&input.display_name, "")?;
    } else if !input.username.is_empty() || !input.display_name.is_empty() {
        return Err(Fault::Invalid);
    }
    if purpose == PasswordLogin {
        // The entire signed input is persisted until expiry, including whitespace.
        if input.email.len() > 254 {
            return Err(Fault::Invalid);
        }
        validation::email(&input.email)?;
    } else if !input.email.is_empty() {
        return Err(Fault::Invalid);
    }
    Ok(purpose)
}

fn verify(input: &AuthBegin, finish: &AuthFinish, transcript: &[u8]) -> Result<(), Fault> {
    use Purpose::*;
    let password = input.purpose() == PasswordLogin
        || input.purpose() == RecoveryFinish && input.reset() == ResetTarget::Password;
    let passkey = matches!(input.purpose(), PasskeyEnroll | PasskeyLogin);
    if password == finish.password.is_empty()
        || finish.device_signature.len() > 72
        || finish.account_signature.len() > 64
        || passkey == finish.credential_json.is_empty()
        || finish.credential_json.len() > 65536
        || finish.code.len() > 6
        || (input.purpose() == TotpConfirm) == finish.code.is_empty()
        || input.account_key.is_empty() != finish.account_signature.is_empty()
    {
        return Err(Fault::Invalid);
    }
    if password {
        validation::password(&finish.password)?;
    }
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &input.device_key)
        .verify(transcript, &finish.device_signature)
        .map_err(|_| Fault::Credentials)?;
    if !input.account_key.is_empty() {
        let key = ed25519_dalek::VerifyingKey::from_bytes(
            input
                .account_key
                .as_slice()
                .try_into()
                .map_err(|_| Fault::Credentials)?,
        )
        .map_err(|_| Fault::Credentials)?;
        let signature = ed25519_dalek::Signature::from_slice(&finish.account_signature)
            .map_err(|_| Fault::Credentials)?;
        key.verify_strict(transcript, &signature)
            .map_err(|_| Fault::Credentials)?;
    }
    Ok(())
}

impl Identity {
    pub async fn auth(&self, token: &[u8], request: api::AuthRequest) -> Reply {
        match request.action.ok_or(Fault::Invalid)? {
            Action::Capabilities(_) if token.is_empty() => {
                Ok(result(Step::Capabilities(api::AuthCapabilities {
                    instance: self.instance.clone(),
                    origin: self.origin.clone(),
                    rp_id: self
                        .passkeys
                        .as_ref()
                        .map_or_else(String::new, |p| p.rp_id().into()),
                })))
            }
            Action::Begin(input) => self.begin(token, input).await,
            Action::Finish(finish) => self.finish(token, finish).await,
            Action::VerifyTotp(proof) if token.is_empty() => self.ticket(proof).await,
            Action::Security(poll) => self.security(token, poll.after).await,
            _ => Err(Fault::Invalid),
        }
    }

    // Charge before entering a credential transaction, so denial and rollback
    // cannot refund guesses. Replicas share each five-minute window.
    async fn charge(&self, kind: &[u8], subject: &[u8], limit: i32) -> Result<(), Fault> {
        let digest = Sha256::new()
            .chain_update(kind)
            .chain_update(subject)
            .finalize();
        let updated = sqlx::query(
            "INSERT INTO auth_budgets(subject,attempts,expires_at) VALUES($1,1,clock_timestamp()+interval '5 minutes')
             ON CONFLICT(subject) DO UPDATE SET
               attempts=CASE WHEN auth_budgets.expires_at<=now() THEN 1 ELSE auth_budgets.attempts+1 END,
               expires_at=CASE WHEN auth_budgets.expires_at<=now() THEN excluded.expires_at ELSE auth_budgets.expires_at END
             WHERE auth_budgets.attempts<$2 OR auth_budgets.expires_at<=now()"
        ).bind(&digest[..]).bind(limit).execute(&self.pool).await?;
        if updated.rows_affected() == 0 {
            return Err(Fault::Limited(300));
        }
        Ok(())
    }

    pub async fn clear_expired(&self) -> Result<(), Fault> {
        sqlx::query(
            "WITH budget_batch AS MATERIALIZED (
                SELECT subject FROM auth_budgets WHERE expires_at<=now() ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED),
             ticket_batch AS MATERIALIZED (
                SELECT digest FROM totp_tickets WHERE expires_at<=now() ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED),
             setup_batch AS MATERIALIZED (
                SELECT account_id FROM totp WHERE expires_at<=now() ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED),
             challenge_batch AS MATERIALIZED (
                SELECT digest FROM auth_challenges WHERE expires_at<=now() ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED),
             budgets AS (DELETE FROM auth_budgets WHERE subject IN (SELECT subject FROM budget_batch)),
             tickets AS (DELETE FROM totp_tickets WHERE digest IN (SELECT digest FROM ticket_batch)),
             setups AS (DELETE FROM totp WHERE account_id IN (SELECT account_id FROM setup_batch))
             DELETE FROM auth_challenges WHERE digest IN (SELECT digest FROM challenge_batch)",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn begin(&self, token: &[u8], input: AuthBegin) -> Reply {
        let purpose = validate(&input)?;
        if primary(purpose) != token.is_empty() {
            return Err(Fault::Invalid);
        }
        self.clear_expired().await?;
        self.charge(b"device", &input.device_key, 60).await?;
        let mut options = String::new();
        let mut ceremony = vec![];
        let mut tx = self.account_tx().await?;
        let mut binding = None;
        if !primary(purpose) {
            let actor = self.bound(&mut tx, token, &input).await?;
            // Avoid starting a provider ceremony that cannot be committed.
            // mutate checks again under the account lock at completion.
            if matches!(
                purpose,
                Purpose::TotpEnroll | Purpose::TotpConfirm | Purpose::PasskeyEnroll
            ) && crate::security::pending(&mut tx, actor.account)
                .await?
                .is_some()
            {
                return Err(Fault::Conflict);
            }
            binding = Some(actor.hash);
            if purpose == Purpose::PasskeyEnroll {
                let excluded =
                    sqlx::query_scalar("SELECT credential_id FROM passkeys WHERE account_id=$1")
                        .bind(actor.account)
                        .fetch_all(&mut *tx)
                        .await?;
                if excluded.len() >= 16 {
                    return Err(Fault::Conflict);
                }
                let handle: Vec<u8> = actor.row.try_get("user_handle")?;
                (options, ceremony) = self
                    .passkeys
                    .as_ref()
                    .ok_or(Fault::Unavailable)?
                    .begin_registration(
                        handle.try_into().map_err(|_| Fault::Unavailable)?,
                        actor.row.try_get("username")?,
                        &excluded,
                    )?;
            }
        } else if purpose == Purpose::PasskeyLogin {
            (options, ceremony) = self
                .passkeys
                .as_ref()
                .ok_or(Fault::Unavailable)?
                .begin_login()?;
        }
        let nonce = random::<32>().to_vec();
        let expires_at_ms = sqlx::query_scalar(
            "INSERT INTO auth_challenges(digest,payload,token_hash,options,ceremony) VALUES($1,$2,$3,$4,$5)
             RETURNING floor(extract(epoch FROM expires_at)*1000)::bigint"
        ).bind(credentials::token_hash(&nonce)?).bind(input.encode_to_vec()).bind(binding)
            .bind(&options).bind(ceremony).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(result(Step::Challenge(AuthChallenge {
            nonce,
            expires_at_ms,
            options_json: options,
        })))
    }

    pub async fn password(&self, email: &str, password: String) -> Result<(i64, i64), Fault> {
        validation::password(&password)?;
        self.charge(b"password", email.as_bytes(), 15).await?;
        let row = sqlx::query("SELECT id,revision,password_hash FROM accounts WHERE email=$1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await?;
        // A missing account still incurs one password verification.
        let encoded = match &row {
            Some(row) => row.try_get("password_hash")?,
            None => self.dummy.as_ref().clone(),
        };
        if !credentials::matches(&self.workers, password, encoded).await? {
            return Err(Fault::Credentials);
        }
        let row = row.ok_or(Fault::Credentials)?;
        Ok((row.try_get("id")?, row.try_get("revision")?))
    }

    async fn finish(&self, token: &[u8], finish: AuthFinish) -> Reply {
        let binding = if token.is_empty() {
            None
        } else {
            Some(credentials::token_hash(token)?)
        };
        let digest = credentials::token_hash(&finish.nonce).map_err(|_| Fault::Credentials)?;
        // Consume once before any signature check. Even a failed proof must
        // restart, and a lost successful reply cannot mint a second session.
        let row = sqlx::query(
            "DELETE FROM auth_challenges WHERE digest=$1 AND token_hash IS NOT DISTINCT FROM $2
             AND expires_at>clock_timestamp() RETURNING payload,revision,options,ceremony,
             floor(extract(epoch FROM expires_at)*1000)::bigint AS expiry",
        )
        .bind(digest)
        .bind(binding)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Fault::Credentials)?;
        let input = AuthBegin::decode(row.try_get::<&[u8], _>("payload")?)
            .map_err(|_| Fault::Unavailable)?;
        let signup = input.purpose() == Purpose::KeySignup;
        let result = self.resolve_challenge(token, finish, input, row).await;
        if signup {
            crate::record_signup(result)
        } else {
            result
        }
    }

    async fn resolve_challenge(
        &self,
        token: &[u8],
        finish: AuthFinish,
        input: AuthBegin,
        row: PgRow,
    ) -> Reply {
        let challenge = AuthChallenge {
            nonce: finish.nonce.clone(),
            expires_at_ms: row.try_get("expiry")?,
            options_json: row.try_get("options")?,
        };
        verify(
            &input,
            &finish,
            &api::auth_transcript(&self.instance, &self.origin, &input, &challenge),
        )?;
        let revision: i64 = row.try_get("revision")?;
        let ceremony: &[u8] = row.try_get("ceremony")?;
        let purpose = input.purpose();
        if !primary(purpose) {
            if purpose == Purpose::TotpConfirm {
                let owner: i64 = sqlx::query_scalar(
                    "SELECT account_id FROM sessions WHERE token_hash=$1 AND expires_at>clock_timestamp()",
                )
                .bind(credentials::token_hash(token)?)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(Fault::Unauthenticated)?;
                self.charge(b"otp", &owner.to_be_bytes(), 8).await?;
            }
            return self
                .mutate(
                    token,
                    input,
                    finish,
                    revision,
                    challenge.expires_at_ms,
                    ceremony,
                )
                .await;
        }
        let mut assertion = None;
        let mut checked_revision = None;
        let account = match purpose {
            Purpose::KeySignup => None,
            Purpose::KeyLogin => {
                self.charge(b"key", &input.account_key, 30).await?;
                Some(
                    sqlx::query_scalar("SELECT id FROM accounts WHERE account_key=$1")
                        .bind(&input.account_key)
                        .fetch_optional(&self.pool)
                        .await?
                        .ok_or(Fault::Credentials)?,
                )
            }
            Purpose::PasswordLogin => {
                let (account, observed) = self
                    .password(&validation::email(&input.email)?, finish.password)
                    .await?;
                checked_revision = Some(observed);
                Some(account)
            }
            Purpose::PasskeyLogin => {
                let (handle, id) = self
                    .passkeys
                    .as_ref()
                    .ok_or(Fault::Unavailable)?
                    .identify(&finish.credential_json)?;
                self.charge(b"passkey", &handle, 30).await?;
                assertion = Some(id);
                Some(
                    sqlx::query_scalar("SELECT id FROM accounts WHERE user_handle=$1")
                        .bind(handle.as_slice())
                        .fetch_optional(&self.pool)
                        .await?
                        .ok_or(Fault::Credentials)?,
                )
            }
            _ => return Err(Fault::Invalid),
        };
        let mut tx = self.account_tx().await?;
        let owner = if let Some(account) = account {
            let owner = lock(&mut tx, account).await?;
            // The account might have changed while Argon2 ran, including
            // during a reset that allocated its revision before Begin.
            let current = owner.try_get::<i64, _>("revision")?;
            if current > revision
                || checked_revision.is_some_and(|expected| expected != current)
                || purpose == Purpose::KeyLogin
                    && owner.try_get::<&[u8], _>("account_key")? != input.account_key
            {
                return Err(Fault::Credentials);
            }
            owner
        } else {
            // The challenge may predate the reserved bot display prefix.
            validation::profile(&input.display_name, "")?;
            sqlx::query("INSERT INTO accounts(account_key,username,display_name) VALUES($1,$2,$3) RETURNING id,username,display_name,bio,revision")
                .bind(&input.account_key).bind(validation::username(&input.username)?).bind(input.display_name.trim())
                .fetch_one(&mut *tx).await.map_err(constraint)?
        };
        check_expiry(&mut tx, challenge.expires_at_ms).await?;
        let account: i64 = owner.try_get("id")?;
        if let Some(id) = assertion {
            let credential: Vec<u8> = sqlx::query_scalar(
                "SELECT credential FROM passkeys WHERE account_id=$1 AND credential_id=$2",
            )
            .bind(account)
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Fault::Credentials)?;
            let updated = self
                .passkeys
                .as_ref()
                .ok_or(Fault::Unavailable)?
                .finish_login(ceremony, &finish.credential_json, &credential)?;
            sqlx::query("UPDATE passkeys SET credential=$2 WHERE credential_id=$1")
                .bind(id)
                .bind(updated)
                .execute(&mut *tx)
                .await?;
        }
        if has_totp(&mut tx, account).await? {
            let ticket = random::<32>().to_vec();
            let expires_at_ms = sqlx::query_scalar(
                "INSERT INTO totp_tickets(digest,account_id,revision,device_key) VALUES($1,$2,$3,$4)
                 RETURNING floor(extract(epoch FROM expires_at)*1000)::bigint")
                .bind(credentials::token_hash(&ticket)?).bind(account).bind(owner.try_get::<i64,_>("revision")?)
                .bind(input.device_key).fetch_one(&mut *tx).await?;
            tx.commit().await?;
            return Ok(result(Step::TotpRequired(api::TotpRequired {
                ticket,
                expires_at_ms,
            })));
        }
        self.bind_session(tx, owner, &input.device_key).await
    }

    async fn ticket(&self, proof: api::VerifyTotp) -> Reply {
        let row = sqlx::query("DELETE FROM totp_tickets WHERE digest=$1 AND expires_at>clock_timestamp()
             RETURNING account_id,revision,device_key,floor(extract(epoch FROM expires_at)*1000)::bigint AS expiry")
            .bind(credentials::token_hash(&proof.ticket).map_err(|_| Fault::Credentials)?)
            .fetch_optional(&self.pool).await?.ok_or(Fault::Credentials)?;
        let account: i64 = row.try_get("account_id")?;
        self.charge(b"otp", &account.to_be_bytes(), 8).await?;
        let mut tx = self.account_tx().await?;
        let owner = lock(&mut tx, account).await?;
        if owner.try_get::<i64, _>("revision")? != row.try_get::<i64, _>("revision")? {
            return Err(Fault::Credentials);
        }
        check_expiry(&mut tx, row.try_get("expiry")?).await?;
        self.accept_code(&mut tx, account, &proof.code, None)
            .await?;
        self.bind_session(tx, owner, row.try_get("device_key")?)
            .await
    }

    async fn bind_session(&self, mut tx: Tx<'_>, owner: PgRow, key: &[u8]) -> Reply {
        let account: i64 = owner.try_get("id")?;
        let device = sqlx::query("INSERT INTO devices(account_id,device_id,device_key) VALUES($1,$2,$3)
             ON CONFLICT(account_id,device_key) DO UPDATE SET device_key=excluded.device_key
             RETURNING device_id,ceil(extract(epoch FROM bound_at+interval '72 hours')*1000)::bigint AS trusted")
            .bind(account).bind(random::<16>().as_slice()).bind(key).fetch_one(&mut *tx).await?;
        self.session(
            tx,
            owner,
            Some(api::Device {
                id: device.try_get("device_id")?,
                trusted_at_ms: device.try_get("trusted")?,
            }),
        )
        .await
    }
}

pub async fn check_expiry(tx: &mut Tx<'_>, expires: i64) -> Result<(), Fault> {
    let live: bool =
        sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())*1000<$1::bigint")
            .bind(expires)
            .fetch_one(&mut **tx)
            .await?;
    if !live {
        return Err(Fault::Credentials);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begin_rejects_ambiguous_or_incomplete_operations() {
        let start = AuthBegin {
            purpose: Purpose::RecoveryStart as i32,
            reset: ResetTarget::Key as i32,
            request_id: vec![1; 16],
            device_key: vec![4; 65],
            ..Default::default()
        };
        assert_eq!(validate(&start), Ok(Purpose::RecoveryStart));
        for invalid in [
            AuthBegin {
                purpose: Purpose::PasswordLogin as i32,
                reset: ResetTarget::Unspecified as i32,
                email: format!("{:>255}", "a@b.test"),
                ..start.clone()
            },
            AuthBegin {
                purpose: 0,
                ..start.clone()
            },
            AuthBegin {
                purpose: i32::MAX,
                ..start.clone()
            },
            AuthBegin {
                reset: 0,
                ..start.clone()
            },
            AuthBegin {
                reset: i32::MAX,
                ..start.clone()
            },
            AuthBegin {
                request_id: vec![0; 15],
                ..start.clone()
            },
            AuthBegin {
                device_key: vec![4; 64],
                ..start.clone()
            },
            AuthBegin {
                account_key: vec![1; 32],
                ..start.clone()
            },
            AuthBegin {
                target_id: vec![1; 16],
                ..start.clone()
            },
            AuthBegin {
                username: "unexpected".into(),
                ..start.clone()
            },
            AuthBegin {
                purpose: Purpose::RecoveryCancel as i32,
                ..start.clone()
            },
            AuthBegin {
                purpose: Purpose::RecoveryFinish as i32,
                target_id: vec![1; 16],
                ..start
            },
        ] {
            assert_eq!(validate(&invalid), Err(Fault::Invalid));
        }
    }
}
