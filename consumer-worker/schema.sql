-- Expired verification codes are unusable even before scheduled deletion.
-- Issuance rows remain for up to a day for rate limits. No raw identities or codes.
CREATE TABLE IF NOT EXISTS lookup_challenges (
  id TEXT PRIMARY KEY,
  email_tag TEXT NOT NULL,
  ip_tag TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  otp_tag TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS lookup_challenges_email_time ON lookup_challenges(email_tag, issued_at);
CREATE INDEX IF NOT EXISTS lookup_challenges_ip_time ON lookup_challenges(ip_tag, issued_at);
CREATE INDEX IF NOT EXISTS lookup_challenges_time ON lookup_challenges(issued_at);
CREATE INDEX IF NOT EXISTS lookup_challenges_provider_time ON lookup_challenges(consumed_at) WHERE consumed_at IS NOT NULL;
