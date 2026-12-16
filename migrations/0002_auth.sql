-- Credentials and discoverable passkey challenges share a monotonic revision
-- sequence so a challenge can predate identification of the account.
CREATE SEQUENCE auth_revision;
ALTER TABLE accounts
    ALTER COLUMN email DROP NOT NULL,
    ALTER COLUMN password_hash DROP NOT NULL,
    ADD COLUMN account_key bytea UNIQUE CHECK (octet_length(account_key)=32),
    ADD COLUMN revision bigint NOT NULL DEFAULT nextval('auth_revision'),
    ADD COLUMN user_handle bytea NOT NULL UNIQUE DEFAULT uuid_send(gen_random_uuid()),
    ADD CONSTRAINT primary_method CHECK (
        (email IS NULL) = (password_hash IS NULL)
        AND (email IS NULL) <> (account_key IS NULL)
    );

CREATE TABLE devices (
    account_id bigint NOT NULL REFERENCES accounts ON DELETE CASCADE,
    device_id bytea NOT NULL CHECK (octet_length(device_id)=16),
    device_key bytea NOT NULL CHECK (octet_length(device_key)=65),
    bound_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (account_id, device_id),
    UNIQUE (account_id, device_key)
);
ALTER TABLE sessions
    ADD COLUMN device_id bytea,
    ADD COLUMN authenticated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN revision bigint,
    ADD FOREIGN KEY (account_id, device_id) REFERENCES devices ON DELETE CASCADE;
CREATE INDEX session_device ON sessions(account_id,device_id);

CREATE TABLE auth_challenges (
    digest bytea PRIMARY KEY,
    payload bytea NOT NULL,
    token_hash bytea,
    revision bigint NOT NULL DEFAULT nextval('auth_revision'),
    options text NOT NULL,
    ceremony bytea NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes'
);
CREATE INDEX auth_expiry ON auth_challenges(expires_at);

CREATE TABLE auth_budgets (
    subject bytea PRIMARY KEY,
    attempts integer NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX auth_budget_expiry ON auth_budgets(expires_at);

CREATE TABLE totp (
    account_id bigint PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
    sealed bytea NOT NULL CHECK (octet_length(sealed)=49),
    last_step bigint,
    enrollment_session bytea,
    expires_at timestamptz,
    CHECK ((last_step IS NULL) = (expires_at IS NOT NULL)
       AND (last_step IS NULL) = (enrollment_session IS NOT NULL))
);
CREATE INDEX totp_expiry ON totp(expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE totp_tickets (
    digest bytea PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts ON DELETE CASCADE,
    revision bigint NOT NULL,
    device_key bytea NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes'
);
CREATE INDEX ticket_expiry ON totp_tickets(expires_at);
CREATE INDEX ticket_owner ON totp_tickets(account_id);

CREATE TABLE passkeys (
    credential_id bytea PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts ON DELETE CASCADE,
    credential bytea NOT NULL
);
CREATE INDEX passkeys_owner ON passkeys(account_id);

-- Keep a receipt after terminal mutations. A reused ID cannot repeat the
-- operation, even after expiry or an intervening device revocation.
CREATE TABLE auth_receipts (
    account_id bigint NOT NULL REFERENCES accounts ON DELETE CASCADE,
    request_id bytea NOT NULL CHECK (octet_length(request_id)=16),
    PRIMARY KEY (account_id,request_id)
);
CREATE TABLE recoveries (
    account_id bigint PRIMARY KEY,
    request_id bytea NOT NULL,
    FOREIGN KEY (account_id,request_id) REFERENCES auth_receipts,
    device_id bytea NOT NULL,
    FOREIGN KEY (account_id,device_id) REFERENCES devices,
    token_hash bytea NOT NULL,
    revision bigint NOT NULL,
    reset integer NOT NULL CHECK (reset BETWEEN 1 AND 4),
    created_at timestamptz NOT NULL,
    ready_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (ready_at >= created_at+interval '24 hours' AND expires_at > ready_at)
);
CREATE INDEX recovery_expiry ON recoveries(expires_at);
CREATE TABLE security_events (
    cursor bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts ON DELETE CASCADE,
    kind text NOT NULL,
    request_id bytea NOT NULL,
    device_id bytea NOT NULL,
    reset integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX event_owner ON security_events(account_id,cursor);
