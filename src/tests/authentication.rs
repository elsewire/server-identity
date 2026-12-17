use super::*;
use api::{
    AuthBegin, AuthChallenge, AuthFinish, AuthPurpose::*, ResetTarget, auth_request::Action,
    auth_result::Step,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

struct Device(EcdsaKeyPair);

impl Device {
    fn new() -> Device {
        let rng = SystemRandom::new();
        let signing = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let key = EcdsaKeyPair::generate_pkcs8(signing, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(signing, key.as_ref(), &rng).unwrap())
    }

    fn input(&self, purpose: api::AuthPurpose) -> AuthBegin {
        AuthBegin {
            purpose: purpose as i32,
            device_key: self.0.public_key().as_ref().to_vec(),
            request_id: random::<16>().to_vec(),
            ..Default::default()
        }
    }

    fn key(&self, key: &SigningKey) -> AuthBegin {
        AuthBegin {
            account_key: key.verifying_key().to_bytes().to_vec(),
            ..self.input(KeyLogin)
        }
    }

    fn recovery(&self, purpose: api::AuthPurpose, target: ResetTarget, id: &[u8]) -> AuthBegin {
        AuthBegin {
            reset: target as i32,
            target_id: id.to_vec(),
            ..self.input(purpose)
        }
    }

    fn sign(
        &self,
        db: &Identity,
        input: &AuthBegin,
        c: &AuthChallenge,
        key: Option<&SigningKey>,
    ) -> AuthFinish {
        let bytes = api::auth_transcript(&db.instance, &db.origin, input, c);
        AuthFinish {
            nonce: c.nonce.clone(),
            device_signature: self
                .0
                .sign(&SystemRandom::new(), &bytes)
                .unwrap()
                .as_ref()
                .to_vec(),
            account_signature: key
                .map(|k| k.sign(&bytes).to_bytes().to_vec())
                .unwrap_or_default(),
            ..Default::default()
        }
    }

    async fn proof(
        &self,
        db: &Identity,
        token: &[u8],
        input: AuthBegin,
        key: Option<&SigningKey>,
    ) -> AuthFinish {
        let c = challenge(db, token, &input).await;
        self.sign(db, &input, &c, key)
    }

    async fn run(
        &self,
        db: &Identity,
        token: &[u8],
        input: AuthBegin,
        key: Option<&SigningKey>,
    ) -> Reply {
        let f = self.proof(db, token, input, key).await;
        call(db, token, Action::Finish(f)).await
    }
}

async fn call(db: &Identity, token: &[u8], action: Action) -> Reply {
    db.dispatch(api::Request {
        version: 1,
        token: token.to_vec(),
        op: Some(Op::Auth(api::AuthRequest {
            action: Some(action),
        })),
    })
    .await
}

fn step(reply: Reply) -> Step {
    let Outcome::Auth(result) = reply.unwrap() else {
        panic!("expected an authentication step")
    };
    result.step.unwrap()
}

fn session(reply: Reply) -> api::Session {
    let Outcome::Session(s) = reply.unwrap() else {
        panic!("expected a session")
    };
    assert!(s.device.is_some());
    s
}

async fn challenge(db: &Identity, token: &[u8], input: &AuthBegin) -> AuthChallenge {
    let Step::Challenge(c) = step(call(db, token, Action::Begin(input.clone())).await) else {
        panic!("expected a challenge")
    };
    c
}

async fn security(db: &Identity, token: &[u8], after: u64) -> api::SecurityState {
    let Step::Security(state) = step(db.security(token, after).await) else {
        panic!("expected security state")
    };
    state
}

async fn age_devices(db: &Identity) {
    sqlx::query("UPDATE devices SET bound_at=clock_timestamp()-interval '72 hours'")
        .execute(&db.pool)
        .await
        .unwrap();
}

async fn age_recovery(db: &Identity) {
    sqlx::query("UPDATE recoveries SET ready_at=ready_at-interval '24 hours',created_at=created_at-interval '24 hours',expires_at=expires_at-interval '24 hours'").execute(&db.pool).await.unwrap();
}

async fn enroll(db: &Identity, a: &Device, token: &[u8]) -> Vec<u8> {
    let Step::TotpSetup(setup) = step(a.run(db, token, a.input(TotpEnroll), None).await) else {
        panic!("expected TOTP setup")
    };
    assert_eq!(setup.secret.len(), 20);
    assert!(!security(db, token, 0).await.totp_enabled);
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM totp WHERE last_step IS NULL")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!sealed.windows(20).any(|x| x == setup.secret));
    let mut f = a.proof(db, token, a.input(TotpConfirm), None).await;
    f.code = "00000X".into();
    assert_eq!(call(db, token, Action::Finish(f)).await, Err(Fault::Code));
    let mut f = a.proof(db, token, a.input(TotpConfirm), None).await;
    let now = security(db, token, 0).await.now_ms;
    f.code = totp::code_at(&setup.secret, now / 30000);
    call(db, token, Action::Finish(f)).await.unwrap();
    assert!(security(db, token, 0).await.totp_enabled);
    setup.secret
}

async fn key_flow(db: &Identity) {
    let a = Device::new();
    let b = Device::new();
    let key = SigningKey::from_bytes(&random());
    let signup = AuthBegin {
        purpose: KeySignup as i32,
        username: "synthetic".into(),
        display_name: "Test account".into(),
        ..a.key(&key)
    };
    let c = challenge(db, &[], &signup).await;
    let mut wrong = signup.clone();
    wrong.display_name.push('X');
    let bad = a.sign(db, &wrong, &c, Some(&key));
    assert_eq!(
        call(db, &[], Action::Finish(bad)).await,
        Err(Fault::Credentials)
    );
    let replay = a.sign(db, &signup, &c, Some(&key));
    assert_eq!(
        call(db, &[], Action::Finish(replay)).await,
        Err(Fault::Credentials)
    );
    let mut other = db.clone();
    other.origin = "https://different.test".into();
    let bad = a.proof(&other, &[], signup.clone(), Some(&key)).await;
    assert_eq!(
        call(db, &[], Action::Finish(bad)).await,
        Err(Fault::Credentials)
    );
    let expired = a.proof(db, &[], signup.clone(), Some(&key)).await;
    sqlx::query("UPDATE auth_challenges SET expires_at=now()")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        call(db, &[], Action::Finish(expired)).await,
        Err(Fault::Credentials)
    );
    let mut invalid = signup.clone();
    invalid.email = "unexpected@elsewire.test".into();
    assert_eq!(
        call(db, &[], Action::Begin(invalid)).await,
        Err(Fault::Invalid)
    );
    let sa = session(a.run(db, &[], signup, Some(&key)).await);
    let sb = session(b.run(db, &[], b.key(&key), Some(&key)).await);
    assert_eq!(sa.profile, sb.profile);
    assert_ne!(sa.device, sb.device);
    let (ta, tb) = (&sa.token, &sb.token);
    let bot = bot_accounts::create(db, ta, "recovery_bot").await.unwrap();
    let state = security(db, tb, 0).await;
    assert!(state.key_account);
    assert_eq!(state.devices.len(), 2);
    assert_eq!(state.current, sb.device);
    assert_eq!(
        call(db, ta, Action::Begin(b.input(TotpEnroll))).await,
        Err(Fault::Credentials)
    );
    let admin = a.proof(db, ta, a.input(TotpEnroll), None).await;
    assert_eq!(
        call(db, tb, Action::Finish(admin.clone())).await,
        Err(Fault::Credentials)
    );
    sqlx::query(
        "UPDATE sessions SET authenticated_at=now()-interval '5 minutes' WHERE token_hash=$1",
    )
    .bind(credentials::token_hash(ta).unwrap())
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        call(db, ta, Action::Finish(admin)).await,
        Err(Fault::Conflict)
    );
    let request = a.recovery(RecoveryStart, ResetTarget::Key, &[]);
    assert_eq!(
        call(db, ta, Action::Begin(request.clone())).await,
        Err(Fault::Conflict)
    );
    age_devices(db).await;
    a.run(db, ta, request.clone(), None).await.unwrap();
    let state = security(db, tb, 0).await;
    let id = state.pending.unwrap().request_id;
    assert_eq!(id, request.request_id);
    assert_eq!(state.events[0].kind, "recovery_started");
    assert_eq!(
        a.run(
            db,
            ta,
            a.recovery(RecoveryCancel, ResetTarget::Key, &id),
            None
        )
        .await,
        Err(Fault::Conflict)
    );
    b.run(
        db,
        tb,
        b.recovery(RecoveryCancel, ResetTarget::Key, &id),
        None,
    )
    .await
    .unwrap();
    let later = security(db, ta, state.events[0].cursor).await;
    assert!(later.pending.is_none());
    assert_eq!(later.events.len(), 1);
    assert_eq!(later.events[0].kind, "recovery_cancelled");
    assert_eq!(a.run(db, ta, request, None).await, Err(Fault::Conflict));
    let req = a.recovery(RecoveryStart, ResetTarget::Key, &[]);
    let id = req.request_id.clone();
    a.run(db, ta, req, None).await.unwrap();
    let new_key = SigningKey::from_bytes(&random());
    let finish = AuthBegin {
        account_key: new_key.verifying_key().to_bytes().to_vec(),
        ..a.recovery(RecoveryFinish, ResetTarget::Key, &id)
    };
    assert_eq!(
        a.run(db, ta, finish.clone(), Some(&new_key)).await,
        Err(Fault::Conflict)
    );
    age_recovery(db).await;
    let stale = a.proof(db, &[], a.key(&key), Some(&key)).await;
    let wrong = AuthBegin {
        device_key: b.input(KeyLogin).device_key,
        ..finish.clone()
    };
    assert_eq!(
        b.run(db, tb, wrong, Some(&new_key)).await,
        Err(Fault::Conflict)
    );
    // If notification persistence fails, credential changes must roll back.
    sqlx::query("ALTER TABLE security_events ADD CONSTRAINT reject_completion CHECK(kind<>'recovery_completed')")
        .execute(&db.pool).await.unwrap();
    assert_eq!(
        a.run(db, ta, finish.clone(), Some(&new_key)).await,
        Err(Fault::Unavailable)
    );
    assert!(security(db, tb, 0).await.pending.is_some());
    assert!(bot_accounts::verify(db, &bot.token, 0).await.is_ok());
    sqlx::query("ALTER TABLE security_events DROP CONSTRAINT reject_completion")
        .execute(&db.pool)
        .await
        .unwrap();
    a.run(db, ta, finish, Some(&new_key)).await.unwrap();
    assert_eq!(
        bot_accounts::verify(db, &bot.token, 0).await,
        Err(Fault::Unauthenticated)
    );
    assert_eq!(
        call(db, &[], Action::Finish(stale)).await,
        Err(Fault::Credentials)
    );
    assert_eq!(
        a.run(db, &[], a.key(&key), Some(&key)).await,
        Err(Fault::Credentials)
    );
    for token in [ta, tb] {
        assert_eq!(
            db.authorize(Authorize {
                token: token.clone(),
                recipient: None
            })
            .await,
            Err(Fault::Unauthenticated)
        );
    }
    let fresh = session(a.run(db, &[], a.key(&new_key), Some(&new_key)).await);
    assert_ne!(sa.device, fresh.device);
    let state = security(db, &fresh.token, 0).await;
    assert_eq!(state.devices.len(), 1);
    assert_eq!(state.events.last().unwrap().kind, "recovery_completed");
    let other = session(b.run(db, &[], b.key(&new_key), Some(&new_key)).await);
    let revoke = AuthBegin {
        target_id: other.device.unwrap().id,
        ..a.input(DeviceRevoke)
    };
    a.run(db, &fresh.token, revoke, None).await.unwrap();
    assert!(db.actor(&other.token).await.is_err());
    let sa = session(a.run(db, &[], a.key(&new_key), Some(&new_key)).await);
    let sb = session(b.run(db, &[], b.key(&new_key), Some(&new_key)).await);
    let (ta, tb) = (&sa.token, &sb.token);
    age_devices(db).await;
    let req = a.recovery(RecoveryStart, ResetTarget::Key, &[]);
    let id = req.request_id.clone();
    a.run(db, ta, req, None).await.unwrap();
    age_recovery(db).await;
    let cancel = b
        .proof(
            db,
            tb,
            b.recovery(RecoveryCancel, ResetTarget::Key, &id),
            None,
        )
        .await;
    let finish = AuthBegin {
        account_key: key.verifying_key().to_bytes().to_vec(),
        ..a.recovery(RecoveryFinish, ResetTarget::Key, &id)
    };
    let complete = a.proof(db, ta, finish, Some(&key)).await;
    let (cancel, complete) = tokio::join!(
        call(db, tb, Action::Finish(cancel)),
        call(db, ta, Action::Finish(complete))
    );
    assert!(matches!(
        (cancel, complete),
        (Ok(_), Err(Fault::Conflict)) | (Err(Fault::Unauthenticated), Ok(_))
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM security_events WHERE request_id=$1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        2
    );
}

async fn pending_revocation(db: &Identity) {
    let a = Device::new();
    let b = Device::new();
    let key = SigningKey::from_bytes(&random());
    let signup = AuthBegin {
        purpose: KeySignup as i32,
        username: "revocation".into(),
        display_name: "Revocation".into(),
        ..a.key(&key)
    };
    let sa = session(a.run(db, &[], signup, Some(&key)).await);
    age_devices(db).await;
    let sb = session(b.run(db, &[], b.key(&key), Some(&key)).await);
    let ta = &sa.token;
    let tb = &sb.token;
    let revoke = AuthBegin {
        target_id: sa.device.unwrap().id,
        ..b.input(DeviceRevoke)
    };
    let revoke_proof = b.proof(db, tb, revoke.clone(), None).await;
    let enroll_proof = b.proof(db, tb, b.input(TotpEnroll), None).await;
    let request = a.recovery(RecoveryStart, ResetTarget::Key, &[]);
    a.run(db, ta, request.clone(), None).await.unwrap();
    for proof in [revoke_proof, enroll_proof] {
        assert_eq!(
            call(db, tb, Action::Finish(proof)).await,
            Err(Fault::Conflict)
        );
    }
    for purpose in [TotpEnroll, TotpConfirm, PasskeyEnroll] {
        assert_eq!(
            call(db, tb, Action::Begin(b.input(purpose))).await,
            Err(Fault::Conflict)
        );
    }
    let cancel = b.recovery(RecoveryCancel, ResetTarget::Key, &request.request_id);
    assert_eq!(
        call(db, tb, Action::Begin(cancel)).await,
        Err(Fault::Conflict)
    );
    assert_eq!(
        security(db, ta, 0).await.pending.unwrap().request_id,
        request.request_id
    );

    // Once trusted, B can revoke the requester. Cancellation, invalidation of
    // old challenges, and revocation commit together.
    age_devices(db).await;
    let old_login = a.proof(db, &[], a.key(&key), Some(&key)).await;
    b.run(db, tb, revoke, None).await.unwrap();
    assert!(matches!(db.actor(ta).await, Err(Fault::Unauthenticated)));
    assert_eq!(
        call(db, &[], Action::Finish(old_login)).await,
        Err(Fault::Credentials)
    );
    let state = security(db, tb, 0).await;
    assert!(state.pending.is_none());
    assert_eq!(state.devices.len(), 1);
    let kinds: Vec<_> = state
        .events
        .iter()
        .map(|event| event.kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        ["recovery_started", "recovery_cancelled", "device_revoked"]
    );
}

async fn key_with_totp(db: &Identity) {
    let a = Device::new();
    let b = Device::new();
    let key = SigningKey::from_bytes(&random());
    let signup = AuthBegin {
        purpose: KeySignup as i32,
        username: "keytotp".into(),
        display_name: "Key with TOTP".into(),
        ..a.key(&key)
    };
    let sa = session(a.run(db, &[], signup, Some(&key)).await);
    let sb = session(b.run(db, &[], b.key(&key), Some(&key)).await);
    age_devices(db).await;

    // A session that no longer covers the delay must fail even when the
    // challenge was issued while the device and session were eligible.
    let start = b.recovery(RecoveryStart, ResetTarget::Key, &[]);
    let proof = b.proof(db, &sb.token, start, None).await;
    sqlx::query("UPDATE sessions SET expires_at=now()+interval '24 hours' WHERE token_hash=$1")
        .bind(credentials::token_hash(&sb.token).unwrap())
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        call(db, &sb.token, Action::Finish(proof)).await,
        Err(Fault::Conflict)
    );
    assert!(security(db, &sa.token, 0).await.pending.is_none());

    let secret = enroll(db, &a, &sa.token).await;
    let proof = b.proof(db, &[], b.key(&key), Some(&key)).await;
    let replies = tokio::join!(
        call(db, &[], Action::Finish(proof.clone())),
        call(db, &[], Action::Finish(proof))
    );
    let ticket = match replies {
        (Ok(result), Err(Fault::Credentials)) | (Err(Fault::Credentials), Ok(result)) => {
            let step = security(db, &sa.token, 0).await.now_ms / 30000;
            verify(Ok(result), totp::code_at(&secret, step + 1))
        }
        _ => panic!("a challenge can produce only one pending ticket"),
    };
    let revoke = AuthBegin {
        target_id: sb.device.unwrap().id,
        ..a.input(DeviceRevoke)
    };
    a.run(db, &sa.token, revoke, None).await.unwrap();
    assert_eq!(call(db, &[], ticket).await, Err(Fault::Credentials));
    assert!(matches!(
        db.actor(&sb.token).await,
        Err(Fault::Unauthenticated)
    ));
}

pub(super) async fn run(db: &Identity) {
    key_flow(db).await;
    pending_revocation(db).await;
    email_flow(db).await;
    key_with_totp(db).await;
}

struct Provider {
    key: SoftPasskey,
    handle: Vec<u8>,
    id: String,
}

impl Provider {
    async fn enroll(db: &Identity, a: &Device, token: &[u8]) -> Self {
        let input = a.input(PasskeyEnroll);
        let c = challenge(db, token, &input).await;
        let mut f = a.sign(db, &input, &c, None);
        let mut options: Value = serde_json::from_str(&c.options_json).unwrap();
        let handle = URL_SAFE_NO_PAD
            .decode(options["user"]["id"].as_str().unwrap())
            .unwrap();
        // This provider needs an explicit credential selection on login.
        options["authenticatorSelection"]["requireResidentKey"] = false.into();
        options["authenticatorSelection"]["residentKey"] = "discouraged".into();
        let mut key = SoftPasskey::new(true);
        let registration = key
            .do_registration(
                url::Url::parse(&db.origin).unwrap(),
                serde_json::from_value(json!({"publicKey":options})).unwrap(),
            )
            .unwrap();
        f.credential_json = serde_json::to_string(&registration).unwrap();
        let id = registration.id.clone();
        call(db, token, Action::Finish(f)).await.unwrap();
        Self { key, handle, id }
    }

    async fn login(&mut self, db: &Identity, a: &Device) -> Reply {
        let input = a.input(PasskeyLogin);
        let c = challenge(db, &[], &input).await;
        let mut f = a.sign(db, &input, &c, None);
        let mut options: Value = serde_json::from_str(&c.options_json).unwrap();
        options["allowCredentials"] = json!([{"id":self.id,"type":"public-key"}]);
        let mut proof = self
            .key
            .do_authentication(
                url::Url::parse(&db.origin).unwrap(),
                serde_json::from_value(json!({"publicKey":options})).unwrap(),
            )
            .unwrap();
        proof.response.user_handle = Some(self.handle.clone());
        f.credential_json = serde_json::to_string(&proof).unwrap();
        call(db, &[], Action::Finish(f)).await
    }
}

async fn password(db: &Identity, a: &Device, password: &str) -> Reply {
    let input = AuthBegin {
        email: signup().email,
        ..a.input(PasswordLogin)
    };
    let mut f = a.proof(db, &[], input, None).await;
    f.password = password.into();
    call(db, &[], Action::Finish(f)).await
}

fn verify(reply: Reply, code: String) -> Action {
    let Step::TotpRequired(ticket) = step(reply) else {
        panic!("TOTP required")
    };
    Action::VerifyTotp(api::VerifyTotp {
        ticket: ticket.ticket,
        code,
    })
}

async fn email_flow(db: &Identity) {
    let mut configured = db.clone();
    let android = format!("android:apk-key-hash:{}", URL_SAFE_NO_PAD.encode([7; 32]));
    configured.passkeys =
        Some(passkeys::Passkeys::new("test.invalid", &db.origin, &android).unwrap());
    let db = &configured;
    let a = Device::new();
    let b = Device::new();
    let sa = session(password(db, &a, &signup().password).await);
    let ta = &sa.token;
    let mut provider = Provider::enroll(db, &a, ta).await;
    let sb = session(provider.login(db, &b).await);
    assert_eq!(sa.profile, sb.profile);
    assert_eq!(security(db, ta, 0).await.passkey_count, 1);
    provider.handle[0] ^= 1;
    assert_eq!(provider.login(db, &b).await, Err(Fault::Credentials));
    provider.handle[0] ^= 1;
    let secret = enroll(db, &a, ta).await;
    assert_eq!(
        db.login(api::Login {
            email: signup().email,
            password: signup().password
        })
        .await,
        Err(Fault::Credentials)
    );
    let last: i64 = sqlx::query_scalar("SELECT last_step FROM totp")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let replay = verify(provider.login(db, &b).await, totp::code_at(&secret, last));
    let Action::VerifyTotp(ref otp) = replay else {
        unreachable!()
    };
    assert!(db.actor(&otp.ticket).await.is_err());
    assert_eq!(call(db, &[], replay.clone()).await, Err(Fault::Code));
    assert_eq!(call(db, &[], replay).await, Err(Fault::Credentials));
    let one = verify(
        provider.login(db, &b).await,
        totp::code_at(&secret, last + 1),
    );
    let two = verify(
        password(db, &b, &signup().password).await,
        totp::code_at(&secret, last + 1),
    );
    let (left, right) = tokio::join!(call(db, &[], one), call(db, &[], two));
    assert!(matches!(
        (left, right),
        (Ok(Outcome::Session(_)), Err(Fault::Code)) | (Err(Fault::Code), Ok(Outcome::Session(_)))
    ));
    age_devices(db).await;
    // Invalid guesses consume a one-use ticket and the durable account budget.
    for expected in [Fault::Code, Fault::Code, Fault::Code, Fault::Limited(300)] {
        let invalid = verify(provider.login(db, &b).await, "invalid".into());
        assert_eq!(call(db, &[], invalid).await, Err(expected));
    }
    let request = a.recovery(RecoveryStart, ResetTarget::Totp, &[]);
    let id = request.request_id.clone();
    a.run(db, ta, request, None).await.unwrap();
    age_recovery(db).await;
    let end = a.recovery(RecoveryFinish, ResetTarget::Totp, &id);
    a.run(db, ta, end, None).await.unwrap();
    assert!(db.actor(ta).await.is_err());
    let sa = session(provider.login(db, &a).await);
    let ta = &sa.token;
    assert!(!security(db, ta, 0).await.totp_enabled);
    assert_eq!(security(db, ta, 0).await.passkey_count, 1);
    age_devices(db).await;
    let req = a.recovery(RecoveryStart, ResetTarget::Password, &[]);
    let id = req.request_id.clone();
    a.run(db, ta, req, None).await.unwrap();
    age_recovery(db).await;
    let end = a.recovery(RecoveryFinish, ResetTarget::Password, &id);
    let mut proof = a.proof(db, ta, end, None).await;
    let replacement = URL_SAFE_NO_PAD.encode(random::<24>());
    proof.password = replacement.clone();
    call(db, ta, Action::Finish(proof)).await.unwrap();
    assert_eq!(
        password(db, &b, &signup().password).await,
        Err(Fault::Credentials)
    );
    let sa = session(password(db, &a, &replacement).await);
    let sb = session(provider.login(db, &b).await);
    age_devices(db).await;
    let req = a.recovery(RecoveryStart, ResetTarget::Passkeys, &[]);
    a.run(db, &sa.token, req, None).await.unwrap();
    db.logout(&sa.token).await.unwrap();
    assert!(security(db, &sb.token, 0).await.pending.is_none());
    let req = b.recovery(RecoveryStart, ResetTarget::Passkeys, &[]);
    let id = req.request_id.clone();
    b.run(db, &sb.token, req, None).await.unwrap();
    age_recovery(db).await;
    let end = b.recovery(RecoveryFinish, ResetTarget::Passkeys, &id);
    b.run(db, &sb.token, end, None).await.unwrap();
    assert_eq!(provider.login(db, &a).await, Err(Fault::Credentials));
    let fresh = session(password(db, &a, &replacement).await);
    assert_eq!(security(db, &fresh.token, 0).await.passkey_count, 0);
}
