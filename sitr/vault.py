"""Encrypted local vault for reversible pseudonymization.

Originals are encrypted at rest with a passphrase-derived key:
PBKDF2-HMAC-SHA256 (600k iterations) + an HMAC-SHA256 counter-mode stream
cipher with encrypt-then-MAC authentication. Only stdlib primitives are used,
composed in the standard way; a wrong passphrase or tampered record fails
authentication instead of returning garbage. The vault file never leaves the
device and is excluded from version control by default.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

_ITERATIONS = 600_000
_VERIFIER = b"sitr-vault-verifier-v1"


class VaultError(Exception):
    pass


def _derive(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise VaultError("A passphrase is required for the vault.")
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _ITERATIONS, dklen=64)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    nonce = secrets.token_bytes(16)
    stream = _keystream(key[:32], nonce, len(plaintext))
    cipher = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(key[32:], nonce + cipher, hashlib.sha256).digest()
    return nonce + tag + cipher


def decrypt(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 48:
        raise VaultError("Corrupt vault record.")
    nonce, tag, cipher = blob[:16], blob[16:48], blob[48:]
    expected = hmac.new(key[32:], nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise VaultError("Wrong passphrase or tampered vault record.")
    stream = _keystream(key[:32], nonce, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream))


class Vault:
    def __init__(self, path: str | Path, passphrase: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path))
        self.db.row_factory = sqlite3.Row
        self._init_schema()
        self.key = self._unlock(passphrase)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _init_schema(self):
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS mappings (
                session_id TEXT NOT NULL, token TEXT NOT NULL, type TEXT NOT NULL,
                original BLOB NOT NULL, PRIMARY KEY (session_id, token));
            """
        )
        self.db.commit()

    def _unlock(self, passphrase: str) -> bytes:
        row = self.db.execute("SELECT v FROM meta WHERE k='salt'").fetchone()
        if row is None:
            salt = secrets.token_bytes(16)
            key = _derive(passphrase, salt)
            self.db.execute("INSERT INTO meta(k,v) VALUES('salt',?)", (salt,))
            self.db.execute("INSERT INTO meta(k,v) VALUES('verifier',?)", (encrypt(key, _VERIFIER),))
            self.db.commit()
            return key
        key = _derive(passphrase, bytes(row["v"]))
        verifier = self.db.execute("SELECT v FROM meta WHERE k='verifier'").fetchone()
        if verifier is None or decrypt(key, bytes(verifier["v"])) != _VERIFIER:
            raise VaultError("Wrong passphrase.")
        return key

    def create_session(self, name: str = "") -> str:
        session_id = uuid.uuid4().hex[:16]
        self.db.execute(
            "INSERT INTO sessions(id,name,created_at) VALUES(?,?,?)",
            (session_id, name or "Untitled session", time.time()),
        )
        self.db.commit()
        return session_id

    def list_sessions(self) -> list[dict]:
        rows = self.db.execute(
            """SELECT s.id, s.name, s.created_at, COUNT(m.token) AS mappings
               FROM sessions s LEFT JOIN mappings m ON m.session_id=s.id
               GROUP BY s.id ORDER BY s.created_at DESC"""
        ).fetchall()
        return [dict(r) for r in rows]

    def put(self, session_id: str, token: str, ftype: str, original: str):
        self.db.execute(
            "INSERT OR REPLACE INTO mappings(session_id,token,type,original) VALUES(?,?,?,?)",
            (session_id, token, ftype, encrypt(self.key, original.encode("utf-8"))),
        )
        self.db.commit()

    def mappings(self, session_id: str) -> dict[str, str]:
        rows = self.db.execute(
            "SELECT token, original FROM mappings WHERE session_id=?", (session_id,)
        ).fetchall()
        if not rows and not self.db.execute(
            "SELECT 1 FROM sessions WHERE id=?", (session_id,)
        ).fetchone():
            raise VaultError("Unknown session.")
        return {r["token"]: decrypt(self.key, bytes(r["original"])).decode("utf-8") for r in rows}

    def delete_session(self, session_id: str):
        self.db.execute("DELETE FROM mappings WHERE session_id=?", (session_id,))
        self.db.execute("DELETE FROM sessions WHERE id=?", (session_id,))
        self.db.commit()

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
