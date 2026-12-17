use super::*;
use server_runtime::bot::{
    Command, Commands, Create, IdentityReply, IdentityRequest, MAX_ID, identity_request::Action,
};

async fn call(db: &Identity, token: &[u8], action: Action) -> Result<IdentityReply, Fault> {
    db.bot(IdentityRequest {
        token: token.to_vec(),
        action: Some(action),
    })
    .await
}

pub(super) async fn create(
    db: &Identity,
    token: &[u8],
    username: &str,
) -> Result<IdentityReply, Fault> {
    call(
        db,
        token,
        Action::Create(Create {
            username: username.into(),
            name: " Helper ".into(),
        }),
    )
    .await
}

pub(super) async fn verify(db: &Identity, token: &[u8], peer: u64) -> Result<IdentityReply, Fault> {
    call(db, token, Action::Verify(peer)).await
}

async fn lookup(db: &Identity, token: &[u8], username: &str) -> Profile {
    let Outcome::Profile(profile) = db
        .dispatch(api::Request {
            version: 1,
            token: token.to_vec(),
            op: Some(Op::Lookup(api::Lookup {
                username: username.into(),
            })),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    profile
}

async fn user(db: &Identity, username: &str) -> api::Session {
    let row = sqlx::query(
        "INSERT INTO accounts(account_key,username,display_name) VALUES($1,$2,$2)
         RETURNING id,username,display_name,bio",
    )
    .bind(random::<32>().as_slice())
    .bind(username)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let Outcome::Session(session) = db
        .session(db.pool.begin().await.unwrap(), row, None)
        .await
        .unwrap()
    else {
        panic!()
    };
    session
}

pub(super) async fn run(db: &Identity) {
    let owner = user(db, "owner").await;
    let other = user(db, "other_owner").await;
    let session = &owner.token;
    let stranger = &other.token;
    assert_eq!(
        lookup(db, session, "existing").await.display_name,
        "[User] [bOt] Before migration"
    );
    assert_eq!(
        create(db, session, "OWNER").await,
        Err(Fault::UsernameTaken)
    );
    let created = create(db, session, "@HelperBot").await.unwrap();
    let token = &created.token;
    let bot = created.bot.unwrap();
    let id = bot.account.as_ref().unwrap().id;
    let peer = other.profile.unwrap().account.unwrap().id;
    assert_eq!(bot.username, "helperbot");
    assert_eq!(created.name, "Helper");
    assert_eq!(token.len(), 32);
    assert_eq!(
        lookup(db, stranger, "helperbot").await.display_name,
        "[Bot] Helper"
    );
    assert!(
        db.authorize(Authorize {
            token: stranger.clone(),
            recipient: bot.account.clone()
        })
        .await
        .unwrap()
        .recipient_is_bot
    );
    let verified = verify(db, token, peer).await.unwrap();
    assert!(verified.token.is_empty());
    assert_eq!(verified.bot, Some(bot));
    assert_eq!(verified.peer.unwrap().username, "other_owner");
    no_credentials(db, id as i64, token).await;
    assert_eq!(verify(db, session, 0).await, Err(Fault::Unauthenticated));
    assert_eq!(
        create(db, token, "nested").await,
        Err(Fault::Unauthenticated)
    );
    let second = create(db, session, "second_bot").await.unwrap();
    let second_id = second.bot.unwrap().account.unwrap().id;
    for target in [id, second_id, MAX_ID] {
        assert_eq!(verify(db, token, target).await, Err(Fault::Forbidden));
    }
    assert_eq!(verify(db, token, MAX_ID + 1).await, Err(Fault::Invalid));
    for action in [Action::Rotate(id), Action::Revoke(id)] {
        assert_eq!(
            call(db, stranger, action.clone()).await,
            Err(Fault::NotFound)
        );
        assert_eq!(call(db, token, action).await, Err(Fault::Unauthenticated));
    }
    metadata(db, token, session).await;
    assert!(
        call(db, &second.token, Action::GetCommands(true))
            .await
            .unwrap()
            .commands
            .is_empty()
    );
    let rotated = call(db, session, Action::Rotate(id)).await.unwrap();
    assert_ne!(rotated.token, *token);
    assert_eq!(
        call(db, token, Action::GetCommands(true)).await,
        Err(Fault::Unauthenticated)
    );
    assert_eq!(
        call(db, &rotated.token, Action::GetCommands(true))
            .await
            .unwrap()
            .commands
            .len(),
        100
    );
    call(db, &rotated.token, Action::SetCommands(Commands::default()))
        .await
        .unwrap();
    assert!(
        call(db, &rotated.token, Action::GetCommands(true))
            .await
            .unwrap()
            .commands
            .is_empty()
    );
    assert_eq!(rotated.name, "Updated");
    assert_eq!(verify(db, token, 0).await, Err(Fault::Unauthenticated));
    assert_eq!(
        call(db, token, Action::SetName("Stale".into())).await,
        Err(Fault::Unauthenticated)
    );
    assert!(verify(db, &rotated.token, 0).await.is_ok());
    for _ in 0..2 {
        assert_eq!(
            call(db, session, Action::Revoke(id)).await,
            Ok(IdentityReply::default())
        );
    }
    assert_eq!(
        verify(db, &rotated.token, 0).await,
        Err(Fault::Unauthenticated)
    );
    let restored = call(db, session, Action::Rotate(id)).await.unwrap();
    assert_eq!(restored.name, "Updated");
    for name in ["third_bot", "fourth_bot"] {
        create(db, session, name).await.unwrap();
    }
    let (a, b) = tokio::join!(
        create(db, session, "fifth_bot"),
        create(db, session, "sixth_bot")
    );
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Fault::QuotaExceeded)) | (Err(Fault::QuotaExceeded), Ok(_))
    ));
    expired_owner(db, stranger).await;
    db.logout(session).await.unwrap();
    assert_eq!(
        call(db, session, Action::Rotate(id)).await,
        Err(Fault::Unauthenticated)
    );
    assert!(verify(db, &restored.token, 0).await.is_ok());
    sqlx::query("DELETE FROM accounts WHERE username='owner'")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        verify(db, &restored.token, 0).await,
        Err(Fault::Unauthenticated)
    );
    assert_eq!(
        verify(db, &second.token, 0).await,
        Err(Fault::Unauthenticated)
    );
}

async fn expired_owner(db: &Identity, session: &[u8]) {
    let created = create(db, session, "expiry_bot").await.unwrap();
    let id = created.bot.unwrap().account.unwrap().id;
    sqlx::query("UPDATE sessions SET expires_at=now() WHERE token_hash=$1")
        .bind(credentials::token_hash(session).unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        create(db, session, "too_late").await,
        Err(Fault::Unauthenticated)
    );
    for action in [Action::Rotate(id), Action::Revoke(id)] {
        assert_eq!(call(db, session, action).await, Err(Fault::Unauthenticated));
    }
    assert!(verify(db, &created.token, 0).await.is_ok());
}

async fn no_credentials(db: &Identity, id: i64, token: &[u8]) {
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT bot_token_hash FROM accounts WHERE id=$1 AND ordinary_id IS NULL
         AND email IS NULL AND password_hash IS NULL AND account_key IS NULL AND user_handle IS NULL"
    ).bind(id).fetch_one(&db.pool).await.unwrap();
    assert_ne!(stored, token);
    assert_ne!(stored, credentials::token_hash(token).unwrap());
    assert!(matches!(db.actor(token).await, Err(Fault::Unauthenticated)));
    assert_eq!(
        db.authorize(Authorize {
            token: token.to_vec(),
            recipient: None
        })
        .await,
        Err(Fault::Unauthenticated)
    );
    let mut tx = db.pool.begin().await.unwrap();
    assert!(matches!(
        auth::lock(&mut tx, id).await,
        Err(Fault::Credentials)
    ));
    tx.rollback().await.unwrap();
    for statement in [
        "UPDATE accounts SET account_key=decode(repeat('00',32),'hex') WHERE id=$1",
        "UPDATE accounts SET email='bot@elsewire.test',password_hash='unused' WHERE id=$1",
        "INSERT INTO sessions(account_id,token_hash) VALUES($1,decode(repeat('aa',32),'hex'))",
        "INSERT INTO devices(account_id,device_id,device_key)
         VALUES($1,decode(repeat('ab',16),'hex'),decode(repeat('cd',65),'hex'))",
        "INSERT INTO passkeys(account_id,credential_id,credential) VALUES($1,'fake','fake')",
        "INSERT INTO totp(account_id,sealed,last_step) VALUES($1,decode(repeat('00',49),'hex'),1)",
        "INSERT INTO totp_tickets(account_id,digest,revision,device_key) VALUES($1,'fake',1,'fake')",
        "INSERT INTO auth_receipts(account_id,request_id) VALUES($1,decode(repeat('00',16),'hex'))",
        "INSERT INTO accounts(bot_owner,username,display_name,user_handle)
         VALUES($1,'nested','[Bot] Nested',NULL)",
    ] {
        let err = sqlx::query(statement)
            .bind(id)
            .execute(&db.pool)
            .await
            .unwrap_err();
        let kind = err.as_database_error().unwrap();
        assert!(kind.is_check_violation() || kind.is_foreign_key_violation());
    }
}

async fn metadata(db: &Identity, token: &[u8], session: &[u8]) {
    let commands = Commands {
        commands: (0..100)
            .map(|n| Command {
                command: format!("{n:032}"),
                description: "🦊".repeat(256),
            })
            .collect(),
    };
    for action in [
        Action::SetName("Updated".into()),
        Action::SetDescription("Long\ndescription".into()),
        Action::SetShortDescription("Short".into()),
        Action::SetCommands(commands.clone()),
    ] {
        assert_eq!(
            call(db, session, action.clone()).await,
            Err(Fault::Unauthenticated)
        );
        assert_eq!(call(db, token, action).await, Ok(IdentityReply::default()));
    }
    let visible = lookup(db, session, "helperbot").await;
    assert_eq!(visible.display_name, "[Bot] Updated");
    assert_eq!(visible.bio, "Short");
    let info = verify(db, token, 0).await.unwrap();
    assert_eq!(info.name, "Updated");
    assert_eq!(info.description, "Long\ndescription");
    assert_eq!(info.short_description, "Short");
    assert!(info.commands.is_empty());
    let saved = call(db, token, Action::GetCommands(true)).await.unwrap();
    assert_eq!(saved.bot, info.bot);
    assert_eq!(saved.commands, commands.commands);
    assert!(saved.token.is_empty());
    assert_eq!(
        call(db, token, Action::GetCommands(false)).await,
        Err(Fault::Invalid)
    );
    assert_eq!(
        call(db, session, Action::GetCommands(true)).await,
        Err(Fault::Unauthenticated)
    );
}
