use crate::{
    Empty, Fault, Identity, Outcome, PgRow, Reply, Tx, api, auth, constraint, credentials,
};
use api::{
    AuthBegin, AuthFinish, AuthPurpose as Purpose, ResetTarget, SecurityState, auth_result::Step,
};
use sqlx::Row;

pub struct Actor {
    pub row: PgRow,
    pub hash: Vec<u8>,
    pub account: i64,
    device: Option<Vec<u8>>,
    trusted: bool,
    fresh: bool,
    covers_delay: bool,
}

// Lock accounts first on every path including logout. Sample database time
// after any wait, and only then resolve the live session and device.
pub async fn actor(tx: &mut Tx<'_>, token: &[u8]) -> Result<Actor, Fault> {
    let hash = credentials::token_hash(token)?;
    let account = sqlx::query_scalar("SELECT account_id FROM sessions WHERE token_hash=$1")
        .bind(&hash)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Fault::Unauthenticated)?;
    let row = auth::lock(tx, account).await?;
    let session = sqlx::query(
        "SELECT s.device_id,coalesce(d.bound_at+interval '72 hours'<=clock_timestamp(),false) AS trusted,
            coalesce(s.revision=$2 AND s.authenticated_at<=clock_timestamp()
              AND s.authenticated_at>clock_timestamp()-interval '5 minutes',false) AS fresh,
            s.expires_at>clock_timestamp()+interval '24 hours' AS covers_delay
         FROM sessions s LEFT JOIN devices d USING(account_id,device_id)
         WHERE s.token_hash=$1 AND s.expires_at>clock_timestamp()")
        .bind(&hash).bind(row.try_get::<i64,_>("revision")?)
        .fetch_optional(&mut **tx).await?.ok_or(Fault::Unauthenticated)?;
    Ok(Actor {
        row,
        hash,
        account,
        device: session.try_get("device_id")?,
        trusted: session.try_get("trusted")?,
        fresh: session.try_get("fresh")?,
        covers_delay: session.try_get("covers_delay")?,
    })
}

async fn event(
    tx: &mut Tx<'_>,
    account: i64,
    kind: &str,
    id: &[u8],
    device: &[u8],
    reset: i32,
) -> Result<(), Fault> {
    sqlx::query("INSERT INTO security_events(account_id,kind,request_id,device_id,reset) VALUES($1,$2,$3,$4,$5)")
        .bind(account).bind(kind).bind(id).bind(device).bind(reset).execute(&mut **tx).await?;
    Ok(())
}

async fn terminal(tx: &mut Tx<'_>, account: i64, kind: &str) -> Result<(), Fault> {
    sqlx::query(
        "WITH ended AS (DELETE FROM recoveries WHERE account_id=$1 RETURNING *)
         INSERT INTO security_events(account_id,kind,request_id,device_id,reset)
         SELECT account_id,$2,request_id,device_id,reset FROM ended",
    )
    .bind(account)
    .bind(kind)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn pending(tx: &mut Tx<'_>, account: i64) -> Result<Option<PgRow>, Fault> {
    let row = sqlx::query(
        "SELECT r.request_id,r.device_id,r.token_hash,r.reset,
        ceil(extract(epoch FROM r.ready_at)*1000)::bigint AS ready,
        floor(extract(epoch FROM r.expires_at)*1000)::bigint AS expiry,
        r.ready_at<=clock_timestamp() AS can_finish,
        r.expires_at>clock_timestamp() AND r.revision=a.revision AND EXISTS (
            SELECT FROM sessions s WHERE s.token_hash=r.token_hash AND s.account_id=r.account_id
                AND s.device_id=r.device_id AND s.expires_at>clock_timestamp()
        ) AS live FROM recoveries r JOIN accounts a ON a.id=r.account_id WHERE r.account_id=$1",
    )
    .bind(account)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(record) = &row
        && !record.try_get::<bool, _>("live")?
    {
        terminal(tx, account, "recovery_expired").await?;
        return Ok(None);
    }
    Ok(row)
}

async fn rotate_revision(tx: &mut Tx<'_>, actor: &Actor) -> Result<(), Fault> {
    let revision: i64 = sqlx::query_scalar(
        "UPDATE accounts SET revision=nextval('auth_revision') WHERE id=$1 RETURNING revision",
    )
    .bind(actor.account)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("UPDATE sessions SET revision=$2 WHERE token_hash=$1")
        .bind(&actor.hash)
        .bind(revision)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM totp_tickets WHERE account_id=$1")
        .bind(actor.account)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM totp WHERE account_id=$1 AND last_step IS NULL")
        .bind(actor.account)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

impl Identity {
    pub async fn logout(&self, token: &[u8]) -> Reply {
        let mut tx = self.pool.begin().await?;
        match actor(&mut tx, token).await {
            Err(Fault::Unauthenticated) if token.len() == 32 => return Ok(Outcome::Ok(Empty {})),
            Err(e) => return Err(e),
            Ok(actor) => {
                if let Some(record) = pending(&mut tx, actor.account).await?
                    && record.try_get::<Vec<u8>, _>("token_hash")? == actor.hash
                {
                    terminal(&mut tx, actor.account, "recovery_cancelled").await?;
                }
                sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
                    .bind(actor.hash)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(Outcome::Ok(Empty {}))
    }

    pub async fn bound(
        &self,
        tx: &mut Tx<'_>,
        token: &[u8],
        input: &AuthBegin,
    ) -> Result<Actor, Fault> {
        let actor = actor(tx, token).await?;
        let device = actor.device.as_ref().ok_or(Fault::Conflict)?;
        let matches: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM devices WHERE account_id=$1 AND device_id=$2 AND device_key=$3)",
        )
        .bind(actor.account)
        .bind(device)
        .bind(&input.device_key)
        .fetch_one(&mut **tx)
        .await?;
        if !matches {
            return Err(Fault::Credentials);
        }
        match input.purpose() {
            Purpose::RecoveryStart | Purpose::RecoveryCancel | Purpose::RecoveryFinish
                if !actor.trusted =>
            {
                Err(Fault::Conflict)
            }
            Purpose::RecoveryStart if !actor.covers_delay => Err(Fault::Conflict),
            Purpose::TotpEnroll
            | Purpose::TotpConfirm
            | Purpose::PasskeyEnroll
            | Purpose::DeviceRevoke
                if !actor.fresh =>
            {
                Err(Fault::Conflict)
            }
            _ => Ok(actor),
        }
    }

    pub async fn mutate(
        &self,
        token: &[u8],
        input: AuthBegin,
        finish: AuthFinish,
        revision: i64,
        expires: i64,
        ceremony: &[u8],
    ) -> Reply {
        use Purpose::*;
        let password =
            if input.purpose() == RecoveryFinish && input.reset() == ResetTarget::Password {
                Some(credentials::hash(&self.workers, finish.password).await?)
            } else {
                None
            };
        let mut tx = self.pool.begin().await?;
        let actor = self.bound(&mut tx, token, &input).await?;
        auth::check_expiry(&mut tx, expires).await?;
        if actor.row.try_get::<i64, _>("revision")? > revision {
            return Err(Fault::Conflict);
        }
        let account = actor.account;
        let device = actor.device.as_ref().ok_or(Fault::Conflict)?;
        let receipt = sqlx::query(
            "INSERT INTO auth_receipts(account_id,request_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(account)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await?;
        if receipt.rows_affected() == 0 {
            return Err(Fault::Conflict);
        }
        let existing = pending(&mut tx, account).await?;
        let mut outcome = Outcome::Ok(Empty {});
        match input.purpose() {
            RecoveryStart if existing.is_none() => start(&mut tx, &actor, &input, device).await?,
            RecoveryCancel | RecoveryFinish => {
                let record = existing.ok_or(Fault::Conflict)?;
                if record.try_get::<Vec<u8>, _>("request_id")? != input.target_id
                    || record.try_get::<i32, _>("reset")? != input.reset
                {
                    return Err(Fault::Conflict);
                }
                if input.purpose() == RecoveryCancel {
                    if record.try_get::<&[u8], _>("device_id")? == device {
                        return Err(Fault::Conflict);
                    }
                    terminal(&mut tx, account, "recovery_cancelled").await?;
                } else {
                    if !record.try_get::<bool, _>("can_finish")?
                        || record.try_get::<Vec<u8>, _>("token_hash")? != actor.hash
                    {
                        return Err(Fault::Conflict);
                    }
                    complete(&mut tx, &actor, &input, password).await?;
                }
            }
            DeviceRevoke => {
                if input.target_id == *device {
                    return Err(Fault::Conflict);
                }
                if let Some(record) = existing {
                    // Revoking the initiator also cancels recovery. Enforce the
                    // same trust requirement as an explicit cancellation.
                    if !actor.trusted
                        || record.try_get::<Vec<u8>, _>("device_id")? != input.target_id
                    {
                        return Err(Fault::Conflict);
                    }
                    terminal(&mut tx, account, "recovery_cancelled").await?;
                }
                let removed =
                    sqlx::query("DELETE FROM devices WHERE account_id=$1 AND device_id=$2")
                        .bind(account)
                        .bind(&input.target_id)
                        .execute(&mut *tx)
                        .await?;
                if removed.rows_affected() == 0 {
                    return Err(Fault::NotFound);
                }
                rotate_revision(&mut tx, &actor).await?;
                event(
                    &mut tx,
                    account,
                    "device_revoked",
                    &input.request_id,
                    &input.target_id,
                    0,
                )
                .await?;
            }
            _ if existing.is_some() => return Err(Fault::Conflict),
            TotpEnroll => {
                outcome = auth::result(Step::TotpSetup(
                    self.enroll(&mut tx, account, &actor.hash).await?,
                ))
            }
            TotpConfirm => {
                self.accept_code(&mut tx, account, &finish.code, Some(&actor.hash))
                    .await?;
                rotate_revision(&mut tx, &actor).await?;
                event(
                    &mut tx,
                    account,
                    "totp_enabled",
                    &input.request_id,
                    device,
                    0,
                )
                .await?;
            }
            PasskeyEnroll => {
                let (id, credential) = self
                    .passkeys
                    .as_ref()
                    .ok_or(Fault::Unavailable)?
                    .finish_registration(ceremony, &finish.credential_json)?;
                let inserted = sqlx::query("INSERT INTO passkeys(credential_id,account_id,credential) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
                    .bind(id).bind(account).bind(credential).execute(&mut *tx).await?;
                if inserted.rows_affected() == 0 {
                    return Err(Fault::Conflict);
                }
                rotate_revision(&mut tx, &actor).await?;
                event(
                    &mut tx,
                    account,
                    "passkey_added",
                    &input.request_id,
                    device,
                    0,
                )
                .await?;
            }
            _ => return Err(Fault::Invalid),
        }
        tx.commit().await?;
        Ok(outcome)
    }

    pub async fn security(&self, token: &[u8], after: u64) -> Reply {
        let mut tx = self.pool.begin().await?;
        let actor = actor(&mut tx, token).await?;
        let account = actor.account;
        let mut state = SecurityState {
            key_account: actor
                .row
                .try_get::<Option<Vec<u8>>, _>("account_key")?
                .is_some(),
            totp_enabled: auth::has_totp(&mut tx, account).await?,
            passkey_count: sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM passkeys WHERE account_id=$1",
            )
            .bind(account)
            .fetch_one(&mut *tx)
            .await? as u32,
            ..Default::default()
        };
        if let Some(row) = pending(&mut tx, account).await? {
            state.pending = Some(api::Recovery {
                request_id: row.try_get("request_id")?,
                device_id: row.try_get("device_id")?,
                reset: row.try_get("reset")?,
                ready_at_ms: row.try_get("ready")?,
                expires_at_ms: row.try_get("expiry")?,
            });
        }
        for row in sqlx::query("SELECT device_id,ceil(extract(epoch FROM bound_at+interval '72 hours')*1000)::bigint AS trusted
            FROM devices WHERE account_id=$1 ORDER BY bound_at,device_id")
            .bind(account).fetch_all(&mut *tx).await? {
            let device=api::Device{id:row.try_get("device_id")?,trusted_at_ms:row.try_get("trusted")?};
            if Some(&device.id)==actor.device.as_ref(){state.current=Some(device.clone());}
            state.devices.push(device);
        }
        for row in sqlx::query("SELECT cursor,kind,request_id,device_id,reset,floor(extract(epoch FROM created_at)*1000)::bigint AS created
            FROM security_events WHERE account_id=$1 AND cursor>$2 ORDER BY cursor LIMIT 65")
            .bind(account).bind(i64::try_from(after).map_err(|_| Fault::Invalid)?).fetch_all(&mut *tx).await? {
            if state.events.len()==64 {state.more=true;break;}
            state.events.push(api::SecurityEvent{
                cursor: row.try_get::<i64,_>("cursor")? as u64,kind:row.try_get("kind")?,
                request_id:row.try_get("request_id")?,device_id:row.try_get("device_id")?,reset:row.try_get("reset")?,
                created_at_ms:row.try_get("created")?,
            });
        }
        state.now_ms =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(auth::result(Step::Security(state)))
    }
}

async fn start(
    tx: &mut Tx<'_>,
    actor: &Actor,
    input: &AuthBegin,
    device: &[u8],
) -> Result<(), Fault> {
    let account = actor.account;
    let key = actor
        .row
        .try_get::<Option<Vec<u8>>, _>("account_key")?
        .is_some();
    let allowed = match input.reset() {
        ResetTarget::Password => !key,
        ResetTarget::Key => key,
        ResetTarget::Totp => auth::has_totp(tx, account).await?,
        ResetTarget::Passkeys => {
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM passkeys WHERE account_id=$1)")
                .bind(account)
                .fetch_one(&mut **tx)
                .await?
        }
        _ => false,
    };
    if !allowed {
        return Err(Fault::Conflict);
    }
    let inserted = sqlx::query("WITH stamp AS (SELECT clock_timestamp() AS started)
         INSERT INTO recoveries(account_id,request_id,device_id,token_hash,revision,reset,created_at,ready_at,expires_at)
         SELECT $1,$2,$3,$4,$5,$6,started,started+interval '24 hours',least(started+interval '48 hours',s.expires_at)
         FROM stamp,sessions s WHERE token_hash=$4 AND expires_at>started+interval '24 hours'")
        .bind(account).bind(&input.request_id).bind(device).bind(&actor.hash).bind(actor.row.try_get::<i64,_>("revision")?)
        .bind(input.reset).execute(&mut **tx).await?;
    if inserted.rows_affected() == 0 {
        return Err(Fault::Conflict);
    }
    event(
        tx,
        account,
        "recovery_started",
        &input.request_id,
        device,
        input.reset,
    )
    .await
}

async fn complete(
    tx: &mut Tx<'_>,
    actor: &Actor,
    input: &AuthBegin,
    password: Option<String>,
) -> Result<(), Fault> {
    let account = actor.account;
    let updated = match input.reset() {
        ResetTarget::Key => {
            sqlx::query("UPDATE accounts SET account_key=$2 WHERE id=$1 AND account_key<>$2")
                .bind(account)
                .bind(&input.account_key)
                .execute(&mut **tx)
                .await
                .map_err(constraint)?
        }
        ResetTarget::Password => {
            sqlx::query("UPDATE accounts SET password_hash=$2 WHERE id=$1 AND email IS NOT NULL")
                .bind(account)
                .bind(password.ok_or(Fault::Invalid)?)
                .execute(&mut **tx)
                .await?
        }
        ResetTarget::Totp => {
            sqlx::query("DELETE FROM totp WHERE account_id=$1 AND last_step IS NOT NULL")
                .bind(account)
                .execute(&mut **tx)
                .await?
        }
        ResetTarget::Passkeys => {
            sqlx::query("DELETE FROM passkeys WHERE account_id=$1")
                .bind(account)
                .execute(&mut **tx)
                .await?
        }
        _ => return Err(Fault::Invalid),
    };
    if updated.rows_affected() == 0 {
        return Err(Fault::Conflict);
    }
    rotate_revision(tx, actor).await?;
    // A previous session may have issued bot credentials before recovery.
    // The recovered owner can rotate them after signing in again.
    sqlx::query("UPDATE accounts SET bot_token_hash=NULL WHERE bot_owner=$1")
        .bind(account)
        .execute(&mut **tx)
        .await?;
    terminal(tx, account, "recovery_completed").await?;
    sqlx::query("DELETE FROM sessions WHERE account_id=$1")
        .bind(account)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM devices WHERE account_id=$1")
        .bind(account)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
