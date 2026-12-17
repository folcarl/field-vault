CREATE TABLE consent (
  subject uuid PRIMARY KEY,
  city text NOT NULL,
  site text NOT NULL,
  policy text NOT NULL,
  channel text NOT NULL,
  accepted timestamptz NOT NULL,
  minor boolean NOT NULL,
  withdrawn timestamptz
);
CREATE TABLE vault (
  token uuid PRIMARY KEY,
  subject uuid NOT NULL REFERENCES consent(subject),
  kind text NOT NULL CHECK(kind IN ('phone','name','dialogue')),
  until_at timestamptz NOT NULL,
  kid int NOT NULL,
  nonce bytea NOT NULL CHECK(octet_length(nonce)=12),
  ciphertext bytea NOT NULL,
  UNIQUE (kid, nonce)
);
CREATE INDEX vault_expire ON vault(until_at);
CREATE TABLE permit (
  token uuid REFERENCES vault(token) ON DELETE CASCADE,
  grantee text NOT NULL,
  action text NOT NULL CHECK(action IN ('read','export')),
  until_at timestamptz NOT NULL,
  PRIMARY KEY (token, grantee, action)
);
CREATE TABLE audit (
  seq bigint PRIMARY KEY,
  body text NOT NULL,
  signature text NOT NULL,
  prev text NOT NULL
);
CREATE FUNCTION append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit is append-only';
END; $$ LANGUAGE plpgsql;
CREATE TRIGGER immutable_ledger BEFORE UPDATE OR DELETE OR TRUNCATE ON audit
  FOR EACH STATEMENT EXECUTE FUNCTION append_only();
