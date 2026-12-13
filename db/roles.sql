-- Roles and grants per profile. Idempotent: recreate-safe via IF NOT EXISTS
-- guards, and each role's grants are reset from a clean state every run so
-- `make db-up` repairs any drift left by tests.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scoped_reader') THEN
    CREATE ROLE scoped_reader LOGIN PASSWORD 'reader_pw';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scoped_analyst') THEN
    CREATE ROLE scoped_analyst LOGIN PASSWORD 'analyst_pw';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scoped_auditor') THEN
    CREATE ROLE scoped_auditor LOGIN PASSWORD 'auditor_pw';
  END IF;
END
$$;

-- Hard role attributes: read-only default, timeouts, connection limit,
-- no elevated flags.
ALTER ROLE scoped_reader  NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
ALTER ROLE scoped_analyst NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
ALTER ROLE scoped_auditor NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;

ALTER ROLE scoped_reader  SET default_transaction_read_only = on;
ALTER ROLE scoped_analyst SET default_transaction_read_only = on;
ALTER ROLE scoped_auditor SET default_transaction_read_only = on;
ALTER ROLE scoped_reader  SET statement_timeout = '2s';
ALTER ROLE scoped_analyst SET statement_timeout = '2s';
ALTER ROLE scoped_auditor SET statement_timeout = '2s';
ALTER ROLE scoped_reader  SET idle_in_transaction_session_timeout = '5s';
ALTER ROLE scoped_analyst SET idle_in_transaction_session_timeout = '5s';
ALTER ROLE scoped_auditor SET idle_in_transaction_session_timeout = '5s';

-- PUBLIC gets only USAGE on the public schema, nothing else.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO PUBLIC;
-- No schema creation or temp tables for anyone but the owner.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE, TEMP ON DATABASE pagila FROM PUBLIC;

-- Clean slate for each profile role: all table and schema privileges off,
-- then the declared grants. This is what makes the file repair drift.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM scoped_reader, scoped_analyst, scoped_auditor;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM scoped_reader, scoped_analyst, scoped_auditor;
REVOKE ALL ON SCHEMA public FROM scoped_reader, scoped_analyst, scoped_auditor;
GRANT USAGE ON SCHEMA public TO scoped_reader, scoped_analyst, scoped_auditor;

-- EXECUTE on functions and procedures is granted to PUBLIC by default, and
-- a SECURITY DEFINER function runs with its owner's privileges, so it bypasses
-- column grants (rewards_report returns SETOF customer, email included).
-- Revoke EXECUTE from PUBLIC and from the profile roles on everything in
-- public, and change the default privileges so future functions created by
-- the owner also start revoked. No profile needs any pagila function.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
REVOKE EXECUTE ON ALL PROCEDURES IN SCHEMA public FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM scoped_reader, scoped_analyst, scoped_auditor;
REVOKE EXECUTE ON ALL PROCEDURES IN SCHEMA public FROM scoped_reader, scoped_analyst, scoped_auditor;
-- No IN SCHEMA here: PUBLIC's EXECUTE is a global default, and Postgres
-- ignores a per-schema revoke of a global default. FUNCTIONS covers
-- procedures too.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- reader: catalog only, no SELECT on user tables.

-- analyst: full SELECT on the reporting tables. payment is partitioned in
-- this pagila version, so its partitions are granted explicitly too.
GRANT SELECT ON film, actor, film_actor, category, film_category, language,
  inventory, rental, payment, payment_p2022_01, payment_p2022_02,
  payment_p2022_03, payment_p2022_04, payment_p2022_05, payment_p2022_06,
  payment_p2022_07, store TO scoped_analyst;
-- analyst: column-level SELECT on customer (no last_name, email, address_id).
GRANT SELECT (customer_id, store_id, first_name, active, create_date) ON customer TO scoped_analyst;

-- auditor: full SELECT on every table except staff, which is column-level
-- without password and picture. The tables are named, because ALL TABLES also
-- covers views, and a view runs with its owner's privileges.
GRANT SELECT ON
  actor, address, category, city, country, customer, film, film_actor, film_category, inventory,
  language, payment, payment_p2022_01, payment_p2022_02, payment_p2022_03, payment_p2022_04,
  payment_p2022_05, payment_p2022_06, payment_p2022_07, rental, store
  TO scoped_auditor;
GRANT SELECT (staff_id, first_name, last_name, address_id, email, store_id,
  active, username, last_update) ON staff TO scoped_auditor;
