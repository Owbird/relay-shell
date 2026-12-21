"""Read a PostgreSQL SSH inventory and import encrypted keys on demand."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import ssl
from pathlib import Path
from typing import TYPE_CHECKING, Any

import asyncpg  # type: ignore[import-untyped]
import asyncssh
from cryptography.fernet import Fernet, InvalidToken

from .errors import RelayError
from .inventory import HostSpec

if TYPE_CHECKING:
    from .sshpool import SshPool

_log = logging.getLogger(__name__)
_MAX_HOSTS = 1000
_MAX_HOPS = 8
_MAX_TOKEN_BYTES = 16384
_DB_TIMEOUT = 5
_ALIAS = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_HOST = re.compile(r"[A-Za-z0-9_:][A-Za-z0-9_.:-]{0,254}")
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_QUERY = """
SELECT alias, hostname, ssh_user, port, jump_alias,
       CASE WHEN octet_length(encrypted_key) <= $1 THEN encrypted_key END AS encrypted_key
FROM relay_shell.ssh_inventory
LIMIT $2
"""


def load_cipher(key_file: str) -> Fernet:
    try:
        with Path(key_file).expanduser().open("rb") as key:
            return Fernet(key.read(128).strip())
    except (OSError, ValueError):
        raise RelayError("could not load the PostgreSQL inventory encryption key") from None


def import_key(cipher: Fernet, spec: HostSpec) -> asyncssh.SSHKey:
    """Authenticate the ciphertext and bind the private key to its inventory alias."""
    prefix = spec.name.encode("ascii") + b"\x00"
    try:
        value = cipher.decrypt(spec.encrypted_key or b"")
        if value.startswith(prefix):
            return asyncssh.import_private_key(value[len(prefix) :])
    except (InvalidToken, ValueError, asyncssh.KeyImportError, asyncssh.KeyEncryptionError):
        pass
    raise RelayError("could not decrypt or import the SSH inventory credential")


def _snapshot(rows: list[Any]) -> dict[str, HostSpec]:
    if len(rows) > _MAX_HOSTS:
        raise ValueError("inventory exceeds host limit")
    hosts = {}
    for row in rows:
        alias, hostname, user, port, jump, token = row
        if (
            not isinstance(alias, str)
            or not _ALIAS.fullmatch(alias)
            or alias in hosts
            or not isinstance(hostname, str)
            or not _HOST.fullmatch(hostname)
            or not isinstance(user, str)
            or not _USER.fullmatch(user)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            or (jump is not None and not isinstance(jump, str))
            or not isinstance(token, bytes)
            or not 1 <= len(token) <= _MAX_TOKEN_BYTES
        ):
            raise ValueError("invalid PostgreSQL inventory row")
        hosts[alias] = HostSpec(
            name=alias,
            hostname=hostname,
            user=user,
            port=port,
            jump=jump,
            known_hosts="strict",
            source="postgres",
            encrypted_key=token,
        )

    for host in hosts.values():
        jump = host.jump
        for _ in range(_MAX_HOPS):
            if jump is None:
                break
            jump = hosts[jump].jump
        else:
            if jump is not None:
                raise ValueError("cyclic or overly long SSH jump chain")
    return hosts


class PostgresInventory:
    def __init__(self, dsn: str, interval: int, pool: SshPool) -> None:
        self._dsn = dsn
        self._tls = ssl.create_default_context(cafile=os.getenv("PGSSLROOTCERT"))
        self._interval = interval
        self._pool = pool
        self._db: asyncpg.Connection | None = None
        self._reported_failure = False

    def close(self) -> None:
        if self._db is not None:
            self._db.terminate()
            self._db = None

    async def refresh(self) -> None:
        was_ready = self._pool.inventory.postgres_ready
        try:
            async with asyncio.timeout(_DB_TIMEOUT):
                if self._db is None or self._db.is_closed():
                    self._db = await asyncpg.connect(dsn=self._dsn, ssl=self._tls)
                hosts = _snapshot(await self._db.fetch(_QUERY, _MAX_TOKEN_BYTES, _MAX_HOSTS + 1))
        except Exception:  # noqa: BLE001 - driver errors can include secrets or row values
            self.close()
            if was_ready or not self._reported_failure:
                _log.warning("PostgreSQL SSH inventory unavailable; managed connections closed")
            self._reported_failure = True
            await self._pool.replace_postgres_inventory(None)
        else:
            await self._pool.replace_postgres_inventory(hosts)
            self._reported_failure = False
            if not was_ready:
                _log.info("PostgreSQL SSH inventory loaded")

    async def watch(self) -> None:
        while True:
            await asyncio.sleep(self._interval)
            await self.refresh()
