-- BlueForge synthetic ledger. All data is fictitious.
CREATE TABLE accounts (
    id            text PRIMARY KEY CHECK (id ~ '^acc_[a-z0-9]{2,32}$'),
    owner_id      text NOT NULL CHECK (owner_id ~ '^usr_[a-z0-9]{2,32}$'),
    display_name  text NOT NULL,
    balance_minor bigint NOT NULL CHECK (balance_minor >= 0),
    currency      char(3) NOT NULL DEFAULT 'VND'
);

CREATE TABLE transfers (
    id           text PRIMARY KEY,
    from_account text NOT NULL REFERENCES accounts(id),
    to_account   text NOT NULL REFERENCES accounts(id),
    amount_minor bigint NOT NULL CHECK (amount_minor > 0),
    memo         text NOT NULL DEFAULT '' CHECK (length(memo) <= 140),
    created_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (from_account <> to_account)
);
CREATE INDEX transfers_from_idx ON transfers (from_account, created_at DESC);
CREATE INDEX transfers_to_idx ON transfers (to_account, created_at DESC);

CREATE TABLE idempotency_keys (
    actor_id    text NOT NULL,
    key         text NOT NULL,
    fingerprint text NOT NULL,
    transfer_id text NOT NULL REFERENCES transfers(id) DEFERRABLE INITIALLY DEFERRED,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (actor_id, key)
);

INSERT INTO accounts (id, owner_id, display_name, balance_minor) VALUES
    ('acc_alice01',   'usr_alice',   'Alice (synthetic)',   5000000),
    ('acc_bob01',     'usr_bob',     'Bob (synthetic)',     2000000),
    ('acc_mallory01', 'usr_mallory', 'Mallory (synthetic)', 100000);
