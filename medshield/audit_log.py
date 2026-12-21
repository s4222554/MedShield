"""Tamper-evident audit ledger with SHA3-256 chaining and RSA signatures."""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa


class TamperEvidentAuditLedger:
    """Append-only cryptographic audit log stored in SQLite (Integrity & Nonrepudiation)."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self._private_key.public_key()
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_ledger (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    rsa_sig_hex TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record(self, actor: str, layer: str, event_type: str, detail: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            previous_hash = row[0] if row else self.GENESIS_HASH
            entry_data = (
                f"{timestamp}|{actor}|{layer}|{event_type}|{detail}|{previous_hash}"
            ).encode("utf-8")
            entry_hash = hashlib.sha3_256(entry_data).hexdigest()

            signature_settings = asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            )
            signature = self._private_key.sign(
                bytes.fromhex(entry_hash),
                signature_settings,
                hashes.SHA256(),
            )
            conn.execute(
                """
                INSERT INTO audit_ledger
                (timestamp, actor, layer, event_type, detail, prev_hash, entry_hash, rsa_sig_hex)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    actor,
                    layer,
                    event_type,
                    detail,
                    previous_hash,
                    entry_hash,
                    signature.hex(),
                ),
            )
            conn.commit()
        return entry_hash

    def verify_chain(self) -> Tuple[bool, str, int]:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT seq_id, timestamp, actor, layer, event_type, detail, prev_hash, entry_hash, rsa_sig_hex "
                "FROM audit_ledger ORDER BY seq_id ASC"
            ).fetchall()
        expected_prev = self.GENESIS_HASH
        for (
            seq_id,
            timestamp,
            actor,
            layer,
            event_type,
            detail,
            previous_hash,
            entry_hash,
            signature_hex,
        ) in rows:
            if previous_hash != expected_prev:
                return False, f"Tampering detected at seq_id={seq_id}: broken prev_hash chain link.", len(rows)
            entry_data = (
                f"{timestamp}|{actor}|{layer}|{event_type}|{detail}|{previous_hash}"
            ).encode("utf-8")
            calculated_hash = hashlib.sha3_256(entry_data).hexdigest()
            if calculated_hash != entry_hash:
                return False, f"Tampering detected at seq_id={seq_id}: SHA3-256 digest mismatch.", len(rows)
            try:
                signature_settings = asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH,
                )
                self.public_key.verify(
                    bytes.fromhex(signature_hex),
                    bytes.fromhex(entry_hash),
                    signature_settings,
                    hashes.SHA256(),
                )
            except Exception:
                return False, f"Tampering detected at seq_id={seq_id}: invalid RSA-2048 signature.", len(rows)
            expected_prev = entry_hash
        return True, f"Verified {len(rows)} signed audit blocks: 100% SHA3-256 and RSA-2048 integrity intact.", len(rows)

    def recent_entries(self, limit: int = 8) -> List[Tuple[Any, ...]]:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            return conn.execute(
                "SELECT seq_id, timestamp, actor, layer, event_type, detail, substr(entry_hash, 1, 14), substr(rsa_sig_hex, 1, 14) "
                "FROM audit_ledger ORDER BY seq_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
