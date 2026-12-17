//! Bot owners use ordinary sessions. A bot can authenticate only through this RPC.
use crate::{
    AccountId, Bytes, Fault, Identity, PgRow, Profile, Response, State, constraint, protobuf,
    random, security, validation,
};
use prost::Message;
use server_runtime::bot::{
    Commands, IdentityReply, IdentityRequest, MAX_ID, identity_request::Action,
};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::HashSet;

const BOT_LIMIT: i64 = 5;
const PREFIX: &str = "[Bot] ";

fn digest(token: &[u8]) -> Result<[u8; 32], Fault> {
    if token.len() != 32 {
        return Err(Fault::Unauthenticated);
    }
    Ok(Sha256::new()
        .chain_update(b"elsewire:bot-token:v1\0")
        .chain_update(token)
        .finalize()
        .into())
}

fn display_name(name: &str) -> Result<String, Fault> {
    if name.chars().any(char::is_control) {
        return Err(Fault::Invalid);
    }
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 - PREFIX.len() || validation::reserved(name) {
        return Err(Fault::Invalid);
    }
    Ok(format!("{PREFIX}{name}"))
}

fn description(value: &str, limit: usize) -> Result<(), Fault> {
    if value.chars().count() > limit || value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(Fault::Invalid);
    }
    Ok(())
}

fn validate_commands(list: &Commands) -> Result<(), Fault> {
    if list.commands.len() > 100 {
        return Err(Fault::Invalid);
    }
    let mut seen = HashSet::new();
    for item in &list.commands {
        if !(1..=32).contains(&item.command.len())
            || !item
                .command
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || !seen.insert(&item.command)
            || item.description.trim().is_empty()
            || item.description.chars().count() > 256
            || item.description.chars().any(char::is_control)
        {
            return Err(Fault::Invalid);
        }
    }
    Ok(())
}

fn bot_id(value: u64) -> Result<i64, Fault> {
    if !(1..=MAX_ID).contains(&value) {
        return Err(Fault::Invalid);
    }
    Ok(value as i64)
}

impl Identity {
    fn bot_profile(&self, row: &PgRow) -> Result<IdentityReply, Fault> {
        Ok(IdentityReply {
            bot: Some(self.participant(row)?),
            name: row
                .try_get::<&str, _>("display_name")?
                .strip_prefix(PREFIX)
                .ok_or(Fault::Unavailable)?
                .to_owned(),
            ..Default::default()
        })
    }

    async fn manage_bot(&self, session: &[u8], action: Action) -> Result<IdentityReply, Fault> {
        let mut tx = self.pool.begin().await?;
        // Serialize quota checks across replicas and recheck session expiry
        // after acquiring the same owner lock as logout and account recovery.
        let owner = security::actor(&mut tx, session).await?.account;
        if let Action::Revoke(id) = action {
            let result =
                sqlx::query("UPDATE accounts SET bot_token_hash=NULL WHERE id=$1 AND bot_owner=$2")
                    .bind(bot_id(id)?)
                    .bind(owner)
                    .execute(&mut *tx)
                    .await?;
            if result.rows_affected() == 0 {
                return Err(Fault::NotFound);
            }
            tx.commit().await?;
            return Ok(IdentityReply::default());
        }

        let token = random::<32>();
        let hash = digest(&token)?;
        let row = match action {
            Action::Create(create) => {
                let username = validation::username(&create.username)?;
                let name = display_name(&create.name)?;
                let count: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM accounts WHERE bot_owner=$1")
                        .bind(owner)
                        .fetch_one(&mut *tx)
                        .await?;
                if count >= BOT_LIMIT {
                    return Err(Fault::QuotaExceeded);
                }
                sqlx::query(
                    "INSERT INTO accounts(username,display_name,user_handle,bot_owner,bot_token_hash)
                     VALUES($1,$2,NULL,$3,$4) RETURNING id,username,display_name",
                )
                .bind(username).bind(name).bind(owner).bind(hash.as_slice())
                .fetch_one(&mut *tx).await.map_err(constraint)?
            }
            Action::Rotate(id) => sqlx::query(
                "UPDATE accounts SET bot_token_hash=$3 WHERE id=$1 AND bot_owner=$2
                     RETURNING id,username,display_name",
            )
            .bind(bot_id(id)?)
            .bind(owner)
            .bind(hash.as_slice())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Fault::NotFound)?,
            _ => return Err(Fault::Invalid),
        };

        let mut reply = self.bot_profile(&row)?;
        tx.commit().await?;
        reply.token = token.to_vec();
        Ok(reply)
    }

    async fn verify_bot(&self, token: &[u8], peer: u64) -> Result<IdentityReply, Fault> {
        let target = if peer == 0 { None } else { Some(bot_id(peer)?) };
        let row = sqlx::query(
            "SELECT b.id,b.username,b.display_name,b.bio,b.bot_description,
                    p.username AS peer
             FROM accounts b LEFT JOIN accounts p ON p.ordinary_id=$2
             WHERE b.bot_token_hash=$1 AND b.bot_owner IS NOT NULL",
        )
        .bind(digest(token)?.as_slice())
        .bind(target)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Fault::Unauthenticated)?;
        let mut reply = self.bot_profile(&row)?;
        if target.is_some() {
            // Use one denial for unknown, automated and uncontacted peers.
            reply.peer = Some(Profile {
                account: Some(AccountId {
                    instance: self.instance.clone(),
                    id: peer,
                }),
                username: row
                    .try_get::<Option<String>, _>("peer")?
                    .ok_or(Fault::Forbidden)?,
                ..Default::default()
            });
        }
        reply.description = row.try_get("bot_description")?;
        reply.short_description = row.try_get("bio")?;
        Ok(reply)
    }

    // Polls reauthorize repeatedly. Fetch the large command list only on demand.
    async fn bot_commands(&self, token: &[u8]) -> Result<IdentityReply, Fault> {
        let row = sqlx::query(
            "SELECT id,username,display_name,bot_commands FROM accounts
             WHERE bot_token_hash=$1 AND bot_owner IS NOT NULL",
        )
        .bind(digest(token)?.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(Fault::Unauthenticated)?;
        let mut reply = self.bot_profile(&row)?;
        reply.commands = Commands::decode(row.try_get::<&[u8], _>("bot_commands")?)
            .map_err(|_| Fault::Unavailable)?
            .commands;
        Ok(reply)
    }

    pub(super) async fn bot(&self, request: IdentityRequest) -> Result<IdentityReply, Fault> {
        let token = &request.token;
        let action = request.action.ok_or(Fault::Invalid)?;
        // Each update rechecks the digest on the locked row. A concurrent
        // rotation cannot authorize a stale write after it commits.
        let update = match action {
            Action::Create(_) | Action::Rotate(_) | Action::Revoke(_) => {
                return self.manage_bot(token, action).await;
            }
            Action::Verify(peer) => return self.verify_bot(token, peer).await,
            Action::GetCommands(true) => return self.bot_commands(token).await,
            Action::GetCommands(false) => return Err(Fault::Invalid),
            Action::SetName(value) => {
                sqlx::query("UPDATE accounts SET display_name=$1 WHERE bot_token_hash=$2")
                    .bind(display_name(&value)?)
            }
            Action::SetDescription(value) => {
                description(&value, 512)?;
                sqlx::query("UPDATE accounts SET bot_description=$1 WHERE bot_token_hash=$2")
                    .bind(value)
            }
            Action::SetShortDescription(value) => {
                description(&value, 120)?;
                sqlx::query("UPDATE accounts SET bio=$1 WHERE bot_token_hash=$2").bind(value)
            }
            Action::SetCommands(list) => {
                validate_commands(&list)?;
                sqlx::query("UPDATE accounts SET bot_commands=$1 WHERE bot_token_hash=$2")
                    .bind(list.encode_to_vec())
            }
        };
        let result = update
            .bind(digest(token)?.as_slice())
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(Fault::Unauthenticated);
        }
        Ok(IdentityReply::default())
    }
}

pub(super) async fn endpoint(State(identity): State<Identity>, body: Bytes) -> Response {
    let result = match IdentityRequest::decode(body) {
        Ok(request) => identity.bot(request).await,
        Err(_) => Err(Fault::Invalid),
    };
    protobuf(result.unwrap_or_else(|failure| IdentityReply {
        error: Some(failure.into()),
        ..Default::default()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use server_runtime::bot::Command;

    #[test]
    fn bounded_credential_and_id() {
        assert_eq!(digest(&[0; 31]), Err(Fault::Unauthenticated));
        assert_eq!(digest(&[0; 33]), Err(Fault::Unauthenticated));
        assert_ne!(digest(&[0; 32]).unwrap(), digest(&[1; 32]).unwrap());
        assert_eq!(bot_id(0), Err(Fault::Invalid));
        assert_eq!(bot_id(MAX_ID), Ok(MAX_ID as i64));
        assert_eq!(bot_id(MAX_ID + 1), Err(Fault::Invalid));
    }

    #[test]
    fn visible_name_and_description_limits() {
        assert_eq!(display_name(" Helper ").unwrap(), "[Bot] Helper");
        assert_eq!(display_name(&"界".repeat(58)).unwrap().chars().count(), 64);
        assert!(display_name(&"界".repeat(59)).is_err());
        for invalid in ["", " ", "\nName", "A\0B", "  [boT] Double"] {
            assert_eq!(display_name(invalid), Err(Fault::Invalid));
        }
        for limit in [120, 512] {
            assert!(description("", limit).is_ok());
            assert!(description("ok\nline", limit).is_ok());
            assert!(description("bad\0text", limit).is_err());
            assert!(description(&"界".repeat(limit), limit).is_ok());
            assert!(description(&"界".repeat(limit + 1), limit).is_err());
        }
    }

    #[test]
    fn unique_commands_fit_storage_even_at_utf8_limit() {
        let mut list = Commands {
            commands: (0..100)
                .map(|n| Command {
                    command: format!("{n:032}"),
                    description: "🦊".repeat(256),
                })
                .collect(),
        };
        assert!(validate_commands(&list).is_ok());
        assert!(list.encoded_len() <= 112_000);
        list.commands.push(Command {
            command: "start".into(),
            description: "Go".into(),
        });
        assert_eq!(validate_commands(&list), Err(Fault::Invalid));
        list.commands.pop();
        list.commands[0] = list.commands[1].clone();
        assert_eq!(validate_commands(&list), Err(Fault::Invalid));
        list.commands.truncate(1);
        for bad in ["", "UPPER", "a-b", "ź", "cat\n", &"x".repeat(33)] {
            list.commands[0].command = bad.into();
            assert_eq!(validate_commands(&list), Err(Fault::Invalid));
        }
        list.commands[0].command = "a".into();
        for bad in ["", " ", "line\nbreak", &"x".repeat(257)] {
            list.commands[0].description = bad.into();
            assert_eq!(validate_commands(&list), Err(Fault::Invalid));
        }
        assert!(validate_commands(&Commands::default()).is_ok());
    }
}
