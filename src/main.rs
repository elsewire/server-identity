//! Email challenges, password authentication, sessions and public profiles.
use axum::{Router, body::Bytes, extract::State, response::Response, routing::post};
use elsewire_protocol::{
    self as api, AccountId, Empty, Profile, request::Op, response::Result as Outcome,
};
use prost::Message as _;
use rand::{Rng, RngCore, rngs::OsRng};
use server_runtime::{
    Authorize, Fault, Parties, Reply, database, protobuf, reply, serve_private, setting,
};
use sqlx::{PgPool, Postgres, Row, Transaction, postgres::PgRow};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use tokio::sync::Semaphore;

mod credentials;
mod mail;
mod validation;

static SIGNUP: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
fn metrics() -> String {
    format!(
        "elsewire_signup_success_total {}\nelsewire_signup_failed_total {}\nelsewire_code_sent_total {}\nelsewire_code_failed_total {}\n",
        SIGNUP.load(Relaxed),
        REJECTED.load(Relaxed),
        SENT.load(Relaxed),
        FAILED.load(Relaxed)
    )
}

#[derive(Clone)]
struct Identity {
    pool: PgPool,
    instance: String,
    mail: mail::Mailer,
    workers: Arc<Semaphore>,
    dummy: Arc<String>,
}

fn constraint(e: sqlx::Error) -> Fault {
    match e.as_database_error().and_then(|db| db.constraint()) {
        Some("accounts_email_key") => Fault::AccountExists,
        Some("accounts_username_key") => Fault::UsernameTaken,
        _ => Fault::Unavailable,
    }
}

impl Identity {
    fn participant(&self, row: &PgRow) -> Result<Profile, Fault> {
        Ok(Profile {
            account: Some(AccountId {
                instance: self.instance.clone(),
                id: row.try_get::<i64, _>("id")? as u64,
            }),
            username: row.try_get("username")?,
            ..Default::default()
        })
    }

    fn profile(&self, row: &PgRow) -> Result<Profile, Fault> {
        Ok(Profile {
            display_name: row.try_get("display_name")?,
            bio: row.try_get("bio")?,
            ..self.participant(row)?
        })
    }

    async fn challenge(&self, email: &str) -> Reply {
        let email = validation::email(email)?;
        let code = format!("{:06}", OsRng.gen_range(0..1_000_000));
        let hash = credentials::hash(&self.workers, code.clone()).await?;
        // Bound catch-up after an outage. Other replicas may be cleaning the same backlog.
        sqlx::query(
            "DELETE FROM challenges WHERE email IN (
                SELECT email FROM challenges WHERE issued_at < now() - interval '10 minutes'
                ORDER BY issued_at LIMIT 64 FOR UPDATE SKIP LOCKED
            )",
        )
        .execute(&self.pool)
        .await?;
        // Reserve the address before sending, including across identity replicas.
        let result = sqlx::query(
            "INSERT INTO challenges(email,code_hash) VALUES ($1,$2)
                ON CONFLICT(email) DO UPDATE SET code_hash=$2,issued_at=clock_timestamp(),attempts=0
                WHERE challenges.issued_at < now() - interval '60 seconds'",
        )
        .bind(&email)
        .bind(&hash)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(Fault::Limited(60));
        }
        if let Err(failure) = self.mail.send(&email, code).await {
            sqlx::query("DELETE FROM challenges WHERE email=$1 AND code_hash=$2")
                .bind(&email)
                .bind(hash)
                .execute(&self.pool)
                .await?;
            return Err(failure);
        }
        Ok(Outcome::Ok(Empty {}))
    }

    async fn signup(&self, input: api::Signup) -> Reply {
        let email = validation::email(&input.email)?;
        let username = validation::username(&input.username)?;
        validation::profile(&input.display_name, "")?;
        validation::password(&input.password)?;
        if input.code.len() != 6 || !input.code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Fault::Code);
        }
        let mut tx = self.pool.begin().await?;
        let encoded: String = sqlx::query_scalar(
            "UPDATE challenges SET attempts=attempts+1 WHERE email=$1 AND attempts<5
             AND issued_at > clock_timestamp()-interval '10 minutes' RETURNING code_hash",
        )
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Fault::Code)?;
        if !credentials::matches(&self.workers, input.code, encoded).await? {
            // Persist unsuccessful guesses too, including the last allowed attempt.
            tx.commit().await?;
            return Err(Fault::Code);
        }
        let password = credentials::hash(&self.workers, input.password).await?;
        let row = sqlx::query(
            "INSERT INTO accounts(email,password_hash,username,display_name) VALUES($1,$2,$3,$4)
            RETURNING id,username,display_name,bio",
        )
        .bind(&email)
        .bind(password)
        .bind(username)
        .bind(input.display_name.trim())
        .fetch_one(&mut *tx)
        .await
        .map_err(constraint)?;
        sqlx::query("DELETE FROM challenges WHERE email=$1")
            .bind(&email)
            .execute(&mut *tx)
            .await?;
        self.session(tx, row).await
    }

    async fn login(&self, input: api::Login) -> Reply {
        let email = validation::email(&input.email)?;
        validation::password(&input.password)?;
        let row = sqlx::query(
            "SELECT id,username,display_name,bio,password_hash FROM accounts WHERE email=$1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        // Verify a dummy PHC string on misses to avoid a fast account-existence oracle.
        let encoded = match &row {
            Some(account) => account.try_get("password_hash")?,
            None => self.dummy.as_ref().clone(),
        };
        if !credentials::matches(&self.workers, input.password, encoded).await? {
            return Err(Fault::Credentials);
        }
        let row = row.ok_or(Fault::Credentials)?;
        self.session(self.pool.begin().await?, row).await
    }

    async fn session(&self, mut tx: Transaction<'_, Postgres>, row: PgRow) -> Reply {
        let mut token = vec![0; 32];
        OsRng.fill_bytes(&mut token);
        sqlx::query(
            "DELETE FROM sessions WHERE token_hash IN (
                SELECT token_hash FROM sessions WHERE expires_at <= now()
                ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
            )",
        )
        .execute(&mut *tx)
        .await?;
        let expires_at_ms = sqlx::query_scalar(
            "INSERT INTO sessions(token_hash,account_id) VALUES($1,$2)
             RETURNING floor(extract(epoch FROM expires_at)*1000)::bigint",
        )
        .bind(credentials::token_hash(&token)?)
        .bind(row.try_get::<i64, _>("id")?)
        .fetch_one(&mut *tx)
        .await?;
        let profile = Some(self.profile(&row)?);
        tx.commit().await?;
        Ok(Outcome::Session(api::Session {
            token,
            profile,
            expires_at_ms,
        }))
    }

    async fn actor(&self, token: &[u8]) -> Result<PgRow, Fault> {
        sqlx::query("SELECT a.id,a.username,a.display_name,a.bio FROM sessions s JOIN accounts a ON a.id=s.account_id
                WHERE token_hash=$1 AND expires_at>now()")
            .bind(credentials::token_hash(token)?).fetch_optional(&self.pool).await?.ok_or(Fault::Unauthenticated)
    }

    async fn authorize(&self, input: Authorize) -> Result<Parties, Fault> {
        // Read a fresh session and both usernames from one snapshot. Defer recipient
        // errors until after authentication, including for non-local addresses.
        let recipient_id = input
            .recipient
            .as_ref()
            .map(|target| {
                if target.instance != self.instance {
                    return Err(Fault::NotFound);
                }
                i64::try_from(target.id).map_err(|_| Fault::Invalid)
            })
            .transpose();
        let row = sqlx::query(
            "SELECT a.id, a.username, (SELECT username FROM accounts WHERE id=$2) AS peer
             FROM sessions s JOIN accounts a ON a.id=s.account_id
             WHERE s.token_hash=$1 AND s.expires_at>now()",
        )
        .bind(credentials::token_hash(&input.token)?)
        .bind(recipient_id.unwrap_or_default())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Fault::Unauthenticated)?;
        recipient_id?;
        let recipient = match input.recipient {
            Some(target) => Some(Profile {
                account: Some(target),
                username: row
                    .try_get::<Option<String>, _>("peer")?
                    .ok_or(Fault::NotFound)?,
                ..Default::default()
            }),
            None => None,
        };
        Ok(Parties {
            actor: Some(self.participant(&row)?),
            recipient,
            error: None,
        })
    }

    async fn dispatch(&self, request: api::Request) -> Reply {
        if request.version != 1 {
            return Err(Fault::Version);
        }
        let op = request.op.ok_or(Fault::Invalid)?;
        match op {
            Op::RequestCode(input) => {
                let result = self.challenge(&input.email).await;
                (if result.is_ok() { &SENT } else { &FAILED }).fetch_add(1, Relaxed);
                result
            }
            Op::Signup(input) => {
                let result = self.signup(input).await;
                (if result.is_ok() { &SIGNUP } else { &REJECTED }).fetch_add(1, Relaxed);
                result
            }
            Op::Login(input) => self.login(input).await,
            Op::Logout(_) => {
                sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
                    .bind(credentials::token_hash(&request.token)?)
                    .execute(&self.pool)
                    .await?;
                Ok(Outcome::Ok(Empty {}))
            }
            Op::Me(_) => Ok(Outcome::Profile(
                self.profile(&self.actor(&request.token).await?)?,
            )),
            Op::Lookup(input) => {
                self.actor(&request.token).await?;
                let row = sqlx::query(
                    "SELECT id,username,display_name,bio FROM accounts WHERE username=$1",
                )
                .bind(validation::username(&input.username)?)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(Fault::NotFound)?;
                Ok(Outcome::Profile(self.profile(&row)?))
            }
            Op::UpdateProfile(input) => {
                let actor = self.actor(&request.token).await?;
                validation::profile(&input.display_name, &input.bio)?;
                let row = sqlx::query(
                    "UPDATE accounts SET username=$1,display_name=$2,bio=$3 WHERE id=$4
                                    RETURNING id,username,display_name,bio",
                )
                .bind(validation::username(&input.username)?)
                .bind(input.display_name.trim())
                .bind(input.bio)
                .bind(actor.try_get::<i64, _>("id")?)
                .fetch_one(&self.pool)
                .await
                .map_err(constraint)?;
                Ok(Outcome::Profile(self.profile(&row)?))
            }
            _ => Err(Fault::Invalid),
        }
    }
}

async fn endpoint(State(identity): State<Identity>, body: Bytes) -> Response {
    reply(match api::Request::decode(body) {
        Ok(request) => identity.dispatch(request).await,
        Err(_) => Err(Fault::Invalid),
    })
}

async fn authorize(State(identity): State<Identity>, body: Bytes) -> Response {
    let result = match Authorize::decode(body) {
        Ok(request) => identity.authorize(request).await,
        Err(_) => Err(Fault::Invalid),
    };
    protobuf(result.unwrap_or_else(|failure| Parties {
        error: Some(failure.into()),
        ..Default::default()
    }))
}

const SCHEMA: &str = include_str!("../migrations/0001_identity.sql");

#[tokio::main]
async fn main() -> io::Result<()> {
    let workers = Arc::new(Semaphore::new(4));
    let dummy = credentials::hash(&workers, "placeholder".into())
        .await
        .map_err(|_| io::Error::other("Argon2 unavailable"))?;
    let identity = Identity {
        pool: database("identity", SCHEMA).await?,
        instance: setting("EW_INSTANCE")?,
        mail: mail::Mailer::configured()?,
        workers,
        dummy: Arc::new(dummy),
    };
    let app = Router::new()
        .route("/v1", post(endpoint))
        .route("/authorize", post(authorize))
        .with_state(identity.clone());
    serve_private(app, identity.pool, metrics).await
}

#[cfg(test)]
mod tests;
