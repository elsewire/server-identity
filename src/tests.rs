use super::*;

mod authentication;
mod bot_accounts;

fn signup() -> api::Signup {
    api::Signup {
        email: "alice@elsewire.test".into(),
        password: "synthetic secret".into(),
        username: "@Alice".into(),
        display_name: "Alice".into(),
        code: "509124".into(),
    }
}

async fn seed(identity: &Identity) {
    let input = signup();
    let hash = credentials::hash(&identity.workers, input.code)
        .await
        .unwrap();
    sqlx::query("INSERT INTO challenges(email,code_hash) VALUES ($1,$2)")
        .bind(input.email)
        .bind(hash)
        .execute(&identity.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn bounded_hash_work_and_independent_salts() {
    let slots = Arc::new(Semaphore::new(1));
    let permit = slots.acquire().await.unwrap();
    assert_eq!(
        credentials::hash(&slots, "value".into()).await,
        Err(Fault::Limited(2))
    );
    drop(permit);
    let first = credentials::hash(&slots, "value".into()).await.unwrap();
    let second = credentials::hash(&slots, "value".into()).await.unwrap();
    assert_ne!(first, second);
    assert!(
        credentials::matches(&slots, "value".into(), first)
            .await
            .unwrap()
    );
    assert!(
        !credentials::matches(&slots, "other".into(), second)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database"]
async fn database_flows() {
    assert_eq!(
        std::env::var("EW_TEST_DATABASE").as_deref(),
        Ok("disposable")
    );
    let legacy = database_with_migrations("identity", &SCHEMAS[..1])
        .await
        .unwrap();
    let token = random::<32>();
    let hash = credentials::token_hash(&token).unwrap();
    sqlx::query("WITH account AS (INSERT INTO accounts(email,password_hash,username,display_name) VALUES('legacy@elsewire.test','unused','legacy','Legacy') RETURNING id)
        INSERT INTO sessions(token_hash,account_id) SELECT $1,id FROM account")
        .bind(hash).execute(&legacy).await.unwrap();
    sqlx::query("INSERT INTO challenges(email,code_hash) VALUES ('old@elsewire.test','preserved')")
        .execute(&legacy)
        .await
        .unwrap();
    legacy.close().await;
    let previous = database_with_migrations("identity", &SCHEMAS[..2])
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO accounts(account_key,username,display_name)
         VALUES($1,'existing','[bOt] Before migration')",
    )
    .bind(random::<32>().as_slice())
    .execute(&previous)
    .await
    .unwrap();
    previous.close().await;
    let (a, b) = tokio::join!(
        database_with_migrations("identity", SCHEMAS),
        database_with_migrations("identity", SCHEMAS)
    );
    b.unwrap().close().await;
    let workers = Arc::new(Semaphore::new(2));
    let dummy = credentials::hash(&workers, "placeholder".into())
        .await
        .unwrap();
    let identity = Identity {
        instance: "test.invalid".into(),
        pool: a.unwrap(),
        origin: "https://test.invalid".into(),
        key: Arc::new(totp::Key::parse(format!("{}\n", "cd".repeat(32)).as_bytes()).unwrap()),
        passkeys: None,
        mail: mail::Mailer::new("127.0.0.1:0", "accounts@elsewire.test").unwrap(),
        workers,
        dummy: Arc::new(dummy),
    };
    assert_eq!(
        identity
            .actor(&token)
            .await
            .unwrap()
            .get::<String, _>("username"),
        "legacy"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT code_hash FROM challenges")
            .fetch_one(&identity.pool)
            .await
            .unwrap(),
        "preserved"
    );
    identity.logout(&token).await.unwrap();
    assert!(
        database_with_migrations("identity", &SCHEMAS[..1])
            .await
            .is_err()
    );
    registration(&identity).await;
    authentication::run(&identity).await;
    bot_accounts::run(&identity).await;
}

async fn registration(identity: &Identity) {
    seed(identity).await;
    sqlx::query(
        "INSERT INTO challenges (email,code_hash,issued_at)
         SELECT 'expired' || n || '@elsewire.test','unused',now()-interval '1 hour'
         FROM generate_series(1,65) AS n",
    )
    .execute(&identity.pool)
    .await
    .unwrap();
    assert_eq!(
        identity.challenge(&signup().email).await,
        Err(Fault::Limited(60))
    );
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM challenges WHERE code_hash='unused'")
            .fetch_one(&identity.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 1);
    sqlx::query("UPDATE challenges SET attempts=4 WHERE email='alice@elsewire.test'")
        .execute(&identity.pool)
        .await
        .unwrap();
    let mut invalid = signup();
    invalid.code = "999999".into();
    assert_eq!(identity.signup(invalid).await, Err(Fault::Code));
    assert_eq!(identity.signup(signup()).await, Err(Fault::Code));
    sqlx::query("UPDATE challenges SET attempts=0, issued_at=now()-interval '11 minutes' WHERE email='alice@elsewire.test'").execute(&identity.pool).await.unwrap();
    assert_eq!(identity.signup(signup()).await, Err(Fault::Code));
    sqlx::query("UPDATE challenges SET issued_at=now() WHERE email='alice@elsewire.test'")
        .execute(&identity.pool)
        .await
        .unwrap();
    let Outcome::Session(session) = identity.signup(signup()).await.unwrap() else {
        panic!()
    };
    assert_eq!(identity.signup(signup()).await, Err(Fault::Code));
    assert_eq!(session.token.len(), 32);
    let token_hash: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_one(&identity.pool)
        .await
        .unwrap();
    assert!(token_hash != session.token);
    let lookup = Op::Lookup(api::Lookup {
        username: "alice".into(),
    });
    let request = |op, token| api::Request {
        version: 1,
        op: Some(op),
        token,
    };
    assert_eq!(
        identity.dispatch(request(lookup.clone(), vec![])).await,
        Err(Fault::Unauthenticated)
    );
    let Outcome::Profile(profile) = identity
        .dispatch(request(lookup, session.token.clone()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(profile.username, "alice");
    assert_eq!(profile.account, session.profile.unwrap().account);
    let updated = Op::UpdateProfile(api::UpdateProfile {
        username: "alice_2".into(),
        display_name: "Updated".into(),
        bio: "Updated bio".into(),
    });
    identity
        .dispatch(request(updated, session.token.clone()))
        .await
        .unwrap();
    let parties = identity
        .authorize(Authorize {
            token: session.token.clone(),
            recipient: None,
        })
        .await
        .unwrap();
    let actor = parties.actor.unwrap();
    assert!(actor.bio.is_empty() && actor.display_name.is_empty());
    assert_eq!(actor.username, "alice_2");
    let recipient = |id, instance: &str| Authorize {
        token: session.token.clone(),
        recipient: Some(AccountId {
            id,
            instance: instance.into(),
        }),
    };
    let id = actor.account.as_ref().unwrap().id;
    let parties = identity
        .authorize(recipient(id, &identity.instance))
        .await
        .unwrap();
    assert_eq!(parties.recipient, Some(actor));
    for unknown in [
        recipient(id, "remote.invalid"),
        recipient(id + 1, &identity.instance),
    ] {
        assert_eq!(identity.authorize(unknown).await, Err(Fault::NotFound));
    }
    for invalid_id in [0, u64::MAX] {
        assert_eq!(
            identity
                .authorize(recipient(invalid_id, &identity.instance))
                .await,
            Err(Fault::Invalid)
        );
    }
    assert_eq!(
        identity
            .login(api::Login {
                email: "missing@elsewire.test".into(),
                password: signup().password
            })
            .await,
        Err(Fault::Credentials)
    );
    let login = api::Login {
        email: signup().email,
        password: signup().password,
    };
    assert_eq!(
        identity
            .login(api::Login {
                password: "incorrect phrase".into(),
                ..login.clone()
            })
            .await,
        Err(Fault::Credentials)
    );
    // Sparse statistics can select a nested-loop plan that rescans a
    // locking LIMIT on each row unless its batch is materialized.
    sqlx::query("ANALYZE sessions")
        .execute(&identity.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO sessions (token_hash,account_id,expires_at)
         SELECT decode(lpad(to_hex(n),64,'0'),'hex'),$1,now()-interval '1 hour'
         FROM generate_series(1,65) AS n",
    )
    .bind(id as i64)
    .execute(&identity.pool)
    .await
    .unwrap();
    let Outcome::Session(other) = identity.login(login).await.unwrap() else {
        panic!()
    };
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE expires_at<=now()")
            .fetch_one(&identity.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 1);
    assert_eq!(other.profile.unwrap().bio, "Updated bio");
    identity
        .dispatch(request(Op::Logout(Empty {}), session.token.clone()))
        .await
        .unwrap();
    assert!(matches!(
        identity.actor(&session.token).await,
        Err(Fault::Unauthenticated)
    ));
    assert_eq!(
        identity.authorize(recipient(id, "remote.invalid")).await,
        Err(Fault::Unauthenticated)
    );
    assert!(identity.actor(&other.token).await.is_ok());
    sqlx::query("UPDATE sessions SET expires_at=now() WHERE token_hash=$1")
        .bind(credentials::token_hash(&other.token).unwrap())
        .execute(&identity.pool)
        .await
        .unwrap();
    assert!(matches!(
        identity.actor(&other.token).await,
        Err(Fault::Unauthenticated)
    ));
    seed(identity).await;
    let mut other = signup();
    other.username = "other".into();
    assert_eq!(identity.signup(other).await, Err(Fault::AccountExists));
}
