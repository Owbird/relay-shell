"""Regression coverage for SSH inventory updates and credential changes."""

from __future__ import annotations

import asyncio
import os
import ssl
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import asyncpg
import asyncssh
import pytest
from cryptography.fernet import Fernet

from relay_shell.config import Settings
from relay_shell.errors import RelayError
from relay_shell.inventory import Inventory
from relay_shell.postgres_inventory import _snapshot, import_key
from relay_shell.server import build_server
from relay_shell.sshpool import SshPool


def _private_key() -> asyncssh.SSHKey:
    return asyncssh.generate_private_key("ssh-ed25519")


def _token(cipher: Fernet, alias: str, key: asyncssh.SSHKey) -> bytes:
    return cipher.encrypt(alias.encode() + b"\x00" + key.export_private_key())


@pytest.fixture
def cipher() -> Fernet:
    return Fernet(Fernet.generate_key())


@pytest.fixture
def pool(cipher: Fernet) -> SshPool:
    return SshPool(Settings(), Inventory("", "", postgres=True), inventory_cipher=cipher)


def test_snapshot_rejects_cycles_and_credentials_are_bound_to_alias(cipher: Fernet) -> None:
    key = _private_key()
    row = ("alpha", "localhost", "tester", 22, None, _token(cipher, "alpha", key))
    spec = _snapshot([row])["alpha"]
    assert import_key(cipher, spec).export_public_key() == key.export_public_key()
    assert "encrypted_key" not in spec.as_dict()
    assert "encrypted_key" not in repr(spec)
    with pytest.raises(RelayError, match="could not decrypt or import"):
        import_key(cipher, replace(spec, name="beta"))
    a = (*row[:4], "beta", row[5])
    b = ("beta", *row[1:4], "alpha", _token(cipher, "beta", key))
    with pytest.raises(ValueError, match="cyclic"):
        _snapshot([a, b])


async def test_jump_rotation_closes_cached_chain_only(pool, cipher, monkeypatch) -> None:
    key = _private_key()
    rows = [
        ("jump", "jump.test", "tester", 22, None, _token(cipher, "jump", key)),
        ("target", "target.test", "tester", 22, "jump", _token(cipher, "target", key)),
        ("other", "other.test", "tester", 22, None, _token(cipher, "other", key)),
    ]
    jump_conn, target_conn, other_conn = [Mock(is_closed=Mock(return_value=False)) for _ in rows]
    dial = AsyncMock(side_effect=[jump_conn, target_conn, other_conn])
    monkeypatch.setattr(asyncssh, "connect", dial)
    await pool.replace_postgres_inventory(_snapshot(rows))

    assert await pool.connect("target") is target_conn
    assert await pool.connect("other") is other_conn
    assert dial.call_args_list[1].kwargs["tunnel"] is jump_conn
    assert dial.call_args_list[1].kwargs["config"] is None
    assert isinstance(dial.call_args_list[1].kwargs["client_keys"][0], asyncssh.SSHKey)
    with pytest.raises(RelayError, match="controls connection settings"):
        await pool.connect("target", known_hosts="ignore")

    await pool.replace_postgres_inventory(_snapshot(rows))
    assert await pool.connect("target") is target_conn
    rows[0] = (*rows[0][:5], _token(cipher, "jump", _private_key()))
    await pool.replace_postgres_inventory(_snapshot(rows))
    jump_conn.close.assert_called_once()
    target_conn.close.assert_called_once()
    other_conn.close.assert_not_called()
    assert await pool.connect("other") is other_conn
    await pool.replace_postgres_inventory(None)
    other_conn.close.assert_called_once()
    with pytest.raises(RelayError, match="unavailable"):
        await pool.connect("other")


async def test_rotation_discards_inflight_connect(pool, cipher, monkeypatch) -> None:
    row = ("alpha", "localhost", "tester", 22, None, _token(cipher, "alpha", _private_key()))
    await pool.replace_postgres_inventory(_snapshot([row]))
    entered, release = asyncio.Event(), asyncio.Event()
    stale = Mock()

    async def dial(*args, **kwargs):
        entered.set()
        await release.wait()
        return stale

    monkeypatch.setattr(asyncssh, "connect", dial)
    dialing = asyncio.create_task(pool.connect("alpha"))
    await asyncio.wait_for(entered.wait(), timeout=2)
    await pool.replace_postgres_inventory(_snapshot([(*row[:3], 2222, *row[4:])]))
    release.set()
    with pytest.raises(RelayError, match="changed during connection"):
        await dialing
    stale.close.assert_called_once()
    assert not pool._conns
    assert not pool._pending


async def test_postgres_lifespan_with_real_ssh(tmp_path: Path, monkeypatch) -> None:
    dsn = os.environ.get("RELAY_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("requires a disposable PostgreSQL database (RELAY_TEST_POSTGRES_DSN)")

    key_data = Fernet.generate_key()
    cipher = Fernet(key_data)
    key_file = tmp_path / "inventory.key"
    key_file.write_bytes(key_data)
    key_file.chmod(0o600)
    current_key = _private_key()
    host_key = _private_key()

    class PublicKeyServer(asyncssh.SSHServer):
        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == "tester" and key == current_key.convert_to_public()

    ssh_server = await asyncssh.create_server(
        PublicKeyServer, "127.0.0.1", 0, server_host_keys=[host_key]
    )
    port = ssh_server.get_port()
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_bytes(f"[127.0.0.1]:{port} ".encode() + host_key.export_public_key())
    monkeypatch.setattr("relay_shell.sshpool._known_hosts_path", lambda: str(known_hosts))
    db = await asyncpg.connect(
        dsn=dsn, ssl=ssl.create_default_context(cafile=os.getenv("PGSSLROOTCERT"))
    )
    try:
        schema = Path("deploy/postgres/inventory.sql").read_text()
        await db.execute(schema)
        await db.execute(
            "INSERT INTO relay_shell.ssh_inventory VALUES ($1,$2,$3,$4,NULL,$5)",
            "test-fleet",
            "127.0.0.1",
            "tester",
            port,
            _token(cipher, "test-fleet", current_key),
        )
        settings = Settings(
            inventory_postgres_dsn=dsn,
            inventory_key_file=str(key_file),
            inventory_refresh_seconds=1,
            audit_path=str(tmp_path / "audit.jsonl"),
        )
        server = build_server(settings)
        app = server.relay
        available, unavailable = asyncio.Event(), asyncio.Event()
        publish = app.ssh.replace_postgres_inventory

        async def observe_snapshot(hosts):
            await publish(hosts)
            if hosts is None:
                available.clear()
                unavailable.set()
            else:
                available.set()

        monkeypatch.setattr(app.ssh, "replace_postgres_inventory", observe_snapshot)
        async with server.settings.lifespan(server):
            assert app.readiness()["ready"]
            listed = await server.call_tool("ssh_hosts", {})
            assert "test-fleet" in str(listed)
            first = await app.ssh.connect("test-fleet")
            current_key = _private_key()
            await db.execute(
                "UPDATE relay_shell.ssh_inventory SET encrypted_key=$1 WHERE alias=$2",
                _token(cipher, "test-fleet", current_key),
                "test-fleet",
            )
            await asyncio.wait_for(first.wait_closed(), timeout=5)
            second = await app.ssh.connect("test-fleet")
            assert second is not first
            await db.execute("DELETE FROM relay_shell.ssh_inventory WHERE alias=$1", "test-fleet")
            await asyncio.wait_for(second.wait_closed(), timeout=5)
            with pytest.raises(RelayError, match="must be an alias"):
                await app.ssh.connect("test-fleet")

            await db.execute("ALTER TABLE relay_shell.ssh_inventory RENAME TO unavailable")
            try:
                await asyncio.wait_for(unavailable.wait(), timeout=5)
                assert (await server.call_tool("ssh_hosts", {})).is_error
                assert not app.readiness()["ready"]
            finally:
                await db.execute("ALTER TABLE relay_shell.unavailable RENAME TO ssh_inventory")
            await asyncio.wait_for(available.wait(), timeout=5)
            assert app.readiness()["ready"]
    finally:
        await db.close()
        ssh_server.close()
        await ssh_server.wait_closed()
