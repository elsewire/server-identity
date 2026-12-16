CREATE TABLE accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    username text NOT NULL UNIQUE,
    display_name text NOT NULL,
    bio text NOT NULL DEFAULT ''
);
CREATE TABLE challenges (
    email text PRIMARY KEY,
    code_hash text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5)
);
CREATE INDEX challenge_age ON challenges (issued_at);
CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash)=32),
    account_id bigint NOT NULL REFERENCES accounts ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '30 days'
);
CREATE INDEX session_expiry ON sessions (expires_at);
