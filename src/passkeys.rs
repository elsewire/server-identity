//! Discoverable WebAuthn credentials. Only the server stores ceremony state.
//! Identity binds that state to the session, device challenge and account revision.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, from_slice, from_str, to_value, to_vec};
use server_runtime::Fault;
use std::{env, io, sync::Arc};
use webauthn_rs::prelude::*;

#[derive(Clone)]
pub(super) struct Passkeys {
    rp: String,
    verifier: Arc<Webauthn>,
}

fn invalid() -> io::Error {
    io::Error::other("Invalid passkey RP or origin configuration")
}

impl Passkeys {
    fn response_json(&self, response: &str) -> Result<Value, Fault> {
        if response.len() > 64 * 1024 {
            return Err(Fault::Invalid);
        }
        let value: Value = from_str(response).map_err(|_| Fault::Credentials)?;
        if value["type"] != "public-key" || value["rawId"] != value["id"] {
            return Err(Fault::Credentials);
        }
        let encoded = value["response"]["clientDataJSON"]
            .as_str()
            .ok_or(Fault::Credentials)?;
        let data = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| Fault::Credentials)?;
        let client: Value = from_slice(&data).map_err(|_| Fault::Credentials)?;
        // Check the signed spelling before the URL parser can normalize a
        // path, userinfo, or whitespace. A URL serializer can add a root slash.
        let origin = client["origin"].as_str().ok_or(Fault::Credentials)?;
        let allowed =
            self.verifier.get_allowed_origins().iter().any(|url| {
                url.as_str() == origin || url.as_str().strip_suffix('/') == Some(origin)
            });
        if !allowed
            || client.get("crossOrigin").is_some_and(|flag| flag != false)
            || client.get("topOrigin").is_some()
        {
            return Err(Fault::Credentials);
        }
        Ok(value)
    }

    pub(super) fn configured() -> io::Result<Option<Self>> {
        let read = |key| match env::var(key) {
            Ok(value) => Ok(value),
            Err(env::VarError::NotPresent) => Ok(String::new()),
            Err(_) => Err(invalid()),
        };
        let rp = read("EW_PASSKEY_RP_ID")?;
        let android = read("EW_ANDROID_ORIGIN")?;
        if rp.is_empty() && android.is_empty() {
            return Ok(None);
        }
        Self::new(&rp, &read("EW_PUBLIC_ORIGIN")?, &android).map(Some)
    }

    pub(super) fn new(rp: &str, origin: &str, android: &str) -> io::Result<Self> {
        let web = Url::parse(origin).map_err(|_| invalid())?;
        let hash = android
            .strip_prefix("android:apk-key-hash:")
            .ok_or_else(invalid)?;
        if web.scheme() != "https"
            || web.origin().ascii_serialization() != origin
            || web.domain() != Some(rp)
            || !rp.contains('.')
            || rp.ends_with('.')
            || URL_SAFE_NO_PAD.decode(hash).map_err(|_| invalid())?.len() != 32
        {
            return Err(invalid());
        }
        let app = Url::parse(android).map_err(|_| invalid())?;
        let verifier = WebauthnBuilder::new(rp, &web)
            .map_err(|_| invalid())?
            .rp_name("Elsewire")
            .append_allowed_origin(&app)
            .build()
            .map_err(|_| invalid())?;
        Ok(Self {
            rp: rp.to_owned(),
            verifier: Arc::new(verifier),
        })
    }

    pub(super) fn rp_id(&self) -> &str {
        &self.rp
    }

    pub(super) fn begin_registration(
        &self,
        user: [u8; 16],
        username: &str,
        exclude: &[Vec<u8>],
    ) -> Result<(String, Vec<u8>), Fault> {
        let excluded = exclude.to_vec();
        let (options, state) = self
            .verifier
            .start_passkey_registration(Uuid::from_bytes(user), username, username, Some(excluded))
            .map_err(|_| Fault::Unavailable)?;
        let mut options = to_value(options.public_key).map_err(|_| Fault::Unavailable)?;
        // Credential Manager takes the inner publicKey object. We require an
        // account chooser on login, so non-discoverable keys cannot be used.
        options["authenticatorSelection"]["residentKey"] = "required".into();
        options["authenticatorSelection"]["requireResidentKey"] = true.into();
        Ok((
            options.to_string(),
            to_vec(&state).map_err(|_| Fault::Unavailable)?,
        ))
    }

    pub(super) fn finish_registration(
        &self,
        state: &[u8],
        response: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), Fault> {
        let state = from_slice(state).map_err(|_| Fault::Unavailable)?;
        let registration = serde_json::from_value(self.response_json(response)?)
            .map_err(|_| Fault::Credentials)?;
        let key = self
            .verifier
            .finish_passkey_registration(&registration, &state)
            .map_err(|_| Fault::Credentials)?;
        let id = key.cred_id().to_vec();
        if id.is_empty() || id.len() > 1023 || id != registration.raw_id.as_slice() {
            return Err(Fault::Credentials);
        }
        Ok((id, to_vec(&key).map_err(|_| Fault::Unavailable)?))
    }

    pub(super) fn begin_login(&self) -> Result<(String, Vec<u8>), Fault> {
        let (options, state) = self
            .verifier
            .start_discoverable_authentication()
            .map_err(|_| Fault::Unavailable)?;
        Ok((
            serde_json::to_string(&options.public_key).map_err(|_| Fault::Unavailable)?,
            to_vec(&state).map_err(|_| Fault::Unavailable)?,
        ))
    }

    // The returned identifiers are selectors only, never proof of identity.
    pub(super) fn identify(&self, response: &str) -> Result<([u8; 16], Vec<u8>), Fault> {
        let assertion = serde_json::from_value(self.response_json(response)?)
            .map_err(|_| Fault::Credentials)?;
        let (user, id) = self
            .verifier
            .identify_discoverable_authentication(&assertion)
            .map_err(|_| Fault::Credentials)?;
        Ok((*user.as_bytes(), id.to_vec()))
    }

    pub(super) fn finish_login(
        &self,
        state: &[u8],
        response: &str,
        credential: &[u8],
    ) -> Result<Vec<u8>, Fault> {
        let mut key: Passkey = from_slice(credential).map_err(|_| Fault::Unavailable)?;
        let state = from_slice(state).map_err(|_| Fault::Unavailable)?;
        let assertion = serde_json::from_value(self.response_json(response)?)
            .map_err(|_| Fault::Credentials)?;
        let auth = self
            .verifier
            .finish_discoverable_authentication_v2(&assertion, state, &key)
            .map_err(|_| Fault::Credentials)?;
        if !auth.user_verified() || key.update_credential(&auth).is_none() {
            return Err(Fault::Credentials);
        }
        to_vec(&key).map_err(|_| Fault::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

    fn app() -> String {
        format!("android:apk-key-hash:{}", URL_SAFE_NO_PAD.encode([7; 32]))
    }

    #[test]
    fn configuration_requires_an_exact_domain_and_signing_digest() {
        for origin in [
            "http://chat.test",
            "https://other.test",
            "https://chat.test/path",
            "https://name@chat.test",
        ] {
            assert!(Passkeys::new("chat.test", origin, &app()).is_err());
        }
        assert!(
            Passkeys::new(
                "chat.test",
                "https://chat.test",
                "android:apk-key-hash:short"
            )
            .is_err()
        );
    }

    #[test]
    fn signed_origin_must_match_the_configured_web_or_app_origin() {
        let android = app();
        let server = Passkeys::new("chat.test", "https://chat.test", &android).unwrap();
        let check = |client: Value| {
            let encoded = URL_SAFE_NO_PAD.encode(client.to_string());
            let response = json!({
                "type":"public-key", "id":"AQ", "rawId":"AQ",
                "response":{"clientDataJSON":encoded}
            });
            server.response_json(&response.to_string()).is_ok()
        };
        for origin in ["https://chat.test", &android] {
            assert!(check(json!({"origin":origin, "crossOrigin":false})));
            assert!(!check(json!({"origin":origin, "crossOrigin":true})));
            assert!(!check(json!({"origin":origin, "topOrigin":origin})));
        }
        for origin in [
            "https://chat.test/other",
            "https://other.test",
            "https://chat.test:8443",
            "https://sub.chat.test",
            "https://name@chat.test",
            &format!("android:apk-key-hash:{}", URL_SAFE_NO_PAD.encode([8; 32])),
        ] {
            assert!(!check(json!({"origin":origin})));
        }
    }

    #[test]
    fn virtual_authenticator_verifies_registration_and_assertion() {
        let origin = Url::parse("https://chat.test").unwrap();
        let server = Passkeys::new("chat.test", "https://chat.test", &app()).unwrap();
        let user = [12; 16];
        let (options, registration) = server.begin_registration(user, "testuser", &[]).unwrap();
        let mut creation: Value = from_str(&options).unwrap();
        assert_eq!(
            creation["authenticatorSelection"]["userVerification"],
            "required"
        );
        assert_eq!(
            creation["authenticatorSelection"]["residentKey"],
            "required"
        );
        // SoftPasskey only stores non-resident credentials. Simulate credential
        // selection in this fixture while retaining the original challenge and UV.
        creation["authenticatorSelection"]["requireResidentKey"] = false.into();
        creation["authenticatorSelection"]["residentKey"] = "discouraged".into();
        let mut provider = SoftPasskey::new(true);
        let options = serde_json::from_value(json!({"publicKey":creation})).unwrap();
        let response = provider.do_registration(origin.clone(), options).unwrap();
        let response = serde_json::to_string(&response).unwrap();
        let (id, credential) = server
            .finish_registration(&registration, &response)
            .unwrap();
        let (_, other) = server.begin_registration(user, "testuser", &[]).unwrap();
        assert!(server.finish_registration(&other, &response).is_err());
        let (options, state) = server.begin_login().unwrap();
        let mut options: Value = from_str(&options).unwrap();
        assert_eq!(options["userVerification"], "required");
        options["allowCredentials"] =
            json!([{"id":URL_SAFE_NO_PAD.encode(&id),"type":"public-key"}]);
        let options = serde_json::from_value(json!({"publicKey":options})).unwrap();
        let mut proof = provider.do_authentication(origin, options).unwrap();
        proof.response.user_handle = Some(user.to_vec());
        let response = serde_json::to_string(&proof).unwrap();
        assert_eq!(server.identify(&response).unwrap(), (user, id));
        let (_, other) = server.begin_login().unwrap();
        assert!(server.finish_login(&other, &response, &credential).is_err());
        server.finish_login(&state, &response, &credential).unwrap();
        proof.response.signature[0] ^= 1;
        assert!(
            server
                .finish_login(&state, &serde_json::to_string(&proof).unwrap(), &credential)
                .is_err()
        );
    }
}
