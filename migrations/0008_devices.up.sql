CREATE TABLE auth_devices (
    id           uuid PRIMARY KEY,
    token_hash   bytea NOT NULL UNIQUE,
    principal_id uuid NOT NULL REFERENCES {{principals}} (id) ON DELETE CASCADE,
    audience     text NOT NULL,
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX idx_auth_devices_principal_id_audience ON auth_devices (principal_id, audience);
CREATE INDEX idx_auth_devices_expires_at ON auth_devices (expires_at);
ALTER TABLE auth_second_step_challenges
    ADD COLUMN reason text NOT NULL DEFAULT 'second_factor' CONSTRAINT auth_second_step_challenges_reason CHECK (reason IN ('second_factor', 'new_device')),
    ADD COLUMN first_factor text NOT NULL DEFAULT '' CONSTRAINT auth_second_step_challenges_first_factor CHECK (first_factor IN ('', 'passkey'));
UPDATE auth_schema SET version = 8;
