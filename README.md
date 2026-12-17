# Elsewire Identity

Identity handles credentials, device trust, recovery and public profiles for one Elsewire 1.0.0 instance. [Core](https://github.com/elsewire/server-core/tree/v1.0.0) calls the private `POST /v1` and `POST /authorize` endpoints over mutual TLS. Profile lookup requires an active session and an exact local username. One SQL query checks the session against the database clock and reads the public profile. An invalid session takes precedence over an invalid or unknown username.

Each login creates an independent session. For every upload chunk, Identity checks the session and resolves both participants. On download it identifies the caller so [Messaging](https://github.com/elsewire/server-messaging/tree/v1.0.0#file-transfers) can check access against the stored message. File contents stay out of Identity.

For [Secret Chats](https://github.com/elsewire/protocol/tree/v0.7.0#secret-chats), Identity authorizes each send and poll with the existing session checks. Core derives the caller's mailbox. Identity resolves recipient accounts. Clients generate their own chat keys and verify public cards independently.

For [voice calls](https://github.com/elsewire/server-core/tree/v1.0.0#voice-relay), Core checks the caller’s session through `POST /authorize` on every relay exchange, including periodic checks during direct calls. Identity receives no audio and does not resolve the destination mailbox. The clients verify the paired device and require mutual consent for direct UDP. A relayed call can generate about 50 session checks per second across both endpoints.

Signing in again creates a new mailbox, even on the same device. Session expiry or revocation blocks future access through that token. Account recovery cannot restore old Secret Chats. A request authorized before revocation can still complete.

For groups and channels, Identity verifies the session and resolves the local account targeted by a membership change. Messaging owns the roster and enforces [room permissions](https://github.com/elsewire/server-messaging/tree/v1.0.0#groups-and-channels).

## Bot accounts

Core calls `POST /internal/bot` over mutual TLS for [bot management and authentication](https://github.com/elsewire/standalone/blob/v1.0.0/BOTS.md). Bots share the local username namespace. Public profiles show `[Bot]` before the name and the short description as the bio. Older ordinary accounts with a conflicting display name appear with a `[User]` prefix. Authorization uses the account record independently of the label.

An ordinary account can own up to five bots. Each bot has a separate token digest and cannot sign in, enroll a device or own another bot. Creation and rotation reveal a new token once. Revocation keeps the bot, username and quota slot. Rotate to restore access. Signing out leaves bots active. Completing account recovery revokes all of the owner's bot tokens.

## Build and test

Check out [server-core v1.0.0](https://github.com/elsewire/server-core/tree/v1.0.0) and [protocol v0.7.0](https://github.com/elsewire/protocol/tree/v0.7.0) alongside this repository. Use Rust 1.100.1 with Clippy, a C compiler and `protoc` 3.21.12.

```sh
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

The database test exercises migration, failed code attempts, expiry, signup, profile updates, bot ownership, credential isolation and revocation. Run it against a fresh disposable PostgreSQL database on a local socket. The example uses the current PostgreSQL role and its default socket directory. Use a new database name on each run.

```sh
(
  set -e
  unset DATABASE_URL_FILE
  db="identity_test_$$"
  createdb "$db"
  trap 'dropdb "$db"' EXIT
  EW_TEST_DATABASE=disposable DATABASE_URL="postgres:///$db" cargo test --locked -- --ignored
)
```

The [regression tests](src/tests.rs) check four timing boundaries. A lookup blocked until session expiry returns `unauthenticated`. A logout that times out waiting for the account lock leaves the session active. A profile update waiting for the same lock observes a logout that committed first. A signup rolls back if the code expires between verification and consumption. The suite passed on PostgreSQL 18.7 with each of `READ COMMITTED`, `REPEATABLE READ` and `SERIALIZABLE` as the database default.

## Configure Identity

Use [Standalone](https://github.com/elsewire/standalone/tree/v1.0.0) for the integrated local demo. To run separately, set the following variables and run `cargo run --locked`.

| Variable | Purpose |
| --- | --- |
| `EW_INSTANCE` | Stable instance name shared with Messaging |
| `EW_PUBLIC_ORIGIN` | Exact canonical client origin without a trailing slash. Use HTTPS except on loopback |
| `EW_TOTP_KEY_FILE` | Private file with 32 random bytes encoded as 64 lowercase hex characters followed by one newline |
| `EW_PASSKEY_RP_ID`, `EW_ANDROID_ORIGIN` | Leave both empty to disable passkeys or [configure both for HTTPS](https://github.com/elsewire/standalone/tree/v1.0.0#passkeys) |
| `DATABASE_URL_FILE` | File containing the URL of a dedicated database owned by Identity. Falls back to `DATABASE_URL` when unset |
| `EW_CA_FILE` | PEM CA dedicated to Core client certificates |
| `EW_CERT_FILE`, `EW_KEY_FILE` | Server certificate chain and private key in PEM format |
| `EW_SMTP_ADDR`, `EW_MAIL_FROM` | Private SMTP relay host and port, and sender address |
| `EW_BIND`, `EW_ADMIN_BIND` | Private mTLS and HTTP admin listeners, default `127.0.0.1:8080` and `127.0.0.1:9090` |

The first start runs a transactional schema migration under a database lock. Use an isolated local database connection or verified TLS. Never share a database with Messaging. Keep the instance name stable across restarts. The SMTP hop is plaintext for a trusted local relay such as Mailpit. Protect the mailbox and use synthetic accounts for local testing.

Identity sets `READ COMMITTED` on each service connection before migration. Account transactions also request it explicitly so statements after a lock wait can see the previous writer's commit. Host, database and role defaults remain unchanged.

PostgreSQL cancels each service statement after four seconds, including time spent waiting for locks. Shorter operator limits still apply. A statement timeout returns `unavailable`. If logout fails, retry it before assuming the session was revoked. Migrations use the operator's original statement timeout.

## Upgrades

[Upgrade all three services from 0.9.0 to 1.0.0](https://github.com/elsewire/standalone/tree/v1.0.0#upgrade-to-100) with Identity schema 3 and Messaging schema 5 unchanged. From 0.8.0, complete the [0.9.0 upgrade](https://github.com/elsewire/standalone/tree/v0.9.0#upgrade-to-090) first.

The [schema 3 migration](migrations/0003_bots.sql) rewrites the accounts table and validates foreign keys so that sessions, devices and other credentials can reference only ordinary accounts. Schedule downtime, verify a consistent backup and [migrate the full 0.7.0 stack together](https://github.com/elsewire/standalone/tree/v0.8.0#upgrade-to-080).

## Device trust and recovery

Share one TOTP encryption key across every replica and restore it with its database. Losing the key makes stored authenticator secrets unreadable.

Existing sessions retain messaging access. A challenge-based sign-in binds a P-256 device key. The portable Ed25519 account key is separate. Once enrolled, TOTP is required for password, key and passkey sign-in. Adding a factor or revoking another device requires a bound session authenticated within five minutes.

- Trust begins 72 hours after binding. Starting recovery requires more than 24 hours of session life remaining.
- A different trusted device may cancel a pending request. Only the initiating session can complete it, after 24 hours and before session expiry or 48 hours from the request, whichever comes first.
- Each reset replaces the account password or key, removes TOTP or clears all passkeys. Completion revokes every session and clears device trust. Security events use a cursor independent of message delivery.

## Registration controls

- Each six-digit code expires in ten minutes and must still be valid when signup consumes it. Five incorrect six-digit guesses exhaust it. Issuance is limited to one code per address every 60 seconds. A new code invalidates its predecessor.
- Passwords require 12–128 characters. Codes and passwords are stored as salted Argon2id hashes. At most four hash operations run concurrently per process.
- Login and signup issue independent 32-byte random bearer tokens valid for 30 days. Only token digests are retained. Logout revokes the presented token.
- Email addresses must be ASCII and are stored in lowercase. A username begins with an ASCII letter followed by letters, digits or underscores, 3–32 characters total. Lookup accepts an optional leading `@`. Display names allow 1–64 characters and bios up to 256.

The private admin listener serves `GET /healthz` for database connectivity and `GET /metrics` for code and signup outcomes. When failures spike, compare SMTP relay health with Core throttling and database availability. Avoid request logging.

Identity checks session expiry on every authorization and resolves the sender and optional recipient in one query. Code requests and session creation clear up to 64 expired challenges and sessions respectively, skipping rows locked by other transactions. A backlog can persist during quiet periods. Expired credentials remain invalid throughout cleanup.

## Contributing

Open a focused pull request with the checks you ran. Run the database test for changes to signup, authorization or session handling.

[Report vulnerabilities privately](https://github.com/elsewire/.github/security/advisories/new). Keep sensitive details out of public issues.

## License

Elsewire is a project by **Zero HQ**. Code uses [AGPL-3.0-only](LICENSE). Documentation uses [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Elsewire branding is reserved.
