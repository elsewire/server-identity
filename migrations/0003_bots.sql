-- A bot has one ordinary owner. A NULL bot token revokes access without
-- freeing the username, changing the principal or discarding its inbox.
ALTER TABLE accounts
    DROP CONSTRAINT primary_method,
    ALTER COLUMN user_handle DROP NOT NULL,
    ADD COLUMN bot_owner bigint,
    ADD COLUMN bot_token_hash bytea CHECK (octet_length(bot_token_hash)=32),
    ADD COLUMN bot_description text NOT NULL DEFAULT '' CHECK (length(bot_description)<=512),
    ADD COLUMN bot_commands bytea NOT NULL DEFAULT '' CHECK (octet_length(bot_commands)<=112000),
    ADD CONSTRAINT primary_method CHECK (
        (bot_owner IS NULL AND user_handle IS NOT NULL AND bot_token_hash IS NULL
            AND bot_description='' AND bot_commands=''
            AND (email IS NULL) = (password_hash IS NULL)
            AND (email IS NULL) <> (account_key IS NULL))
        OR
        (bot_owner IS NOT NULL AND user_handle IS NULL AND email IS NULL
            AND password_hash IS NULL AND account_key IS NULL
            AND id BETWEEN 1 AND 9007199254740991
            AND display_name LIKE '[Bot] %' AND length(display_name) BETWEEN 7 AND 64
            AND length(bio)<=120)
    );
CREATE UNIQUE INDEX bot_tokens ON accounts(bot_token_hash) WHERE bot_token_hash IS NOT NULL;
CREATE INDEX bot_ownership ON accounts(bot_owner) WHERE bot_owner IS NOT NULL;

-- Only ordinary accounts expose a key to credential and ownership FKs.
-- Enforce that distinction even for device-less legacy sessions.
ALTER TABLE accounts ADD COLUMN ordinary_id bigint
    GENERATED ALWAYS AS (CASE WHEN bot_owner IS NULL THEN id END) STORED UNIQUE;
ALTER TABLE accounts ADD FOREIGN KEY (bot_owner) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
ALTER TABLE sessions DROP CONSTRAINT sessions_account_id_fkey,
    ADD FOREIGN KEY (account_id) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
ALTER TABLE devices DROP CONSTRAINT devices_account_id_fkey,
    ADD FOREIGN KEY (account_id) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
ALTER TABLE totp DROP CONSTRAINT totp_account_id_fkey,
    ADD FOREIGN KEY (account_id) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
ALTER TABLE totp_tickets DROP CONSTRAINT totp_tickets_account_id_fkey,
    ADD FOREIGN KEY (account_id) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
ALTER TABLE passkeys DROP CONSTRAINT passkeys_account_id_fkey,
    ADD FOREIGN KEY (account_id) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
ALTER TABLE auth_receipts DROP CONSTRAINT auth_receipts_account_id_fkey,
    ADD FOREIGN KEY (account_id) REFERENCES accounts(ordinary_id) ON DELETE CASCADE;
