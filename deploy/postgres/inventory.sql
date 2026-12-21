BEGIN;

CREATE SCHEMA IF NOT EXISTS relay_shell;
REVOKE ALL ON SCHEMA relay_shell FROM PUBLIC;

CREATE TABLE IF NOT EXISTS relay_shell.ssh_inventory (
    alias text PRIMARY KEY CHECK (alias ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'),
    hostname text NOT NULL CHECK (hostname ~ '^[A-Za-z0-9_:][A-Za-z0-9_.:-]{0,254}$'),
    ssh_user text NOT NULL CHECK (ssh_user ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'),
    port integer NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    jump_alias text REFERENCES relay_shell.ssh_inventory(alias) DEFERRABLE INITIALLY DEFERRED,
    encrypted_key bytea NOT NULL CHECK (octet_length(encrypted_key) BETWEEN 1 AND 16384),
    CHECK (jump_alias IS DISTINCT FROM alias)
);

REVOKE ALL ON relay_shell.ssh_inventory FROM PUBLIC;

COMMIT;
