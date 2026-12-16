-- Runs once, when the pgdata volume is first created: read-only role for the claims_db MCP.
-- The API grants it SELECT on the de-identified claims_summary view and determinations (no PHI tables).
-- Plain SQL on purpose: works on Windows checkouts (no exec bit, no line-ending issues).
-- Change the password later with:  ALTER ROLE readonly_user PASSWORD '...';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'readonly_user') THEN
    CREATE ROLE readonly_user LOGIN PASSWORD 'readonly-docker';
  END IF;
END $$;
GRANT CONNECT ON DATABASE claims_mock TO readonly_user;
