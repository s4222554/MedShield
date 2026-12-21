"""Core MedShield services and security controls."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import os
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import numpy as np
from cryptography.fernet import Fernet
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from .audit_log import TamperEvidentAuditLedger
from .settings import (
    ALLOWED_DIAGNOSTIC_MODES,
    ALLOWED_MEDICAL_IPS,
    DATASET_PATH,
    LAB_FILENAME_RE,
    PATIENT_ID_RE,
    SEARCH_QUERY_RE,
    SHORTENER_DOMAINS,
    SUSPICIOUS_TLDS,
    TRUSTED_DOMAINS,
    USERNAME_RE,
    XSS_TAG_RE,
)
from .password_hashing import derive_pbkdf2


class MedShieldEngine:
    MAX_FAILED_ATTEMPTS = 5
    WINDOW_SECONDS = 300.0
    LOCKOUT_SECONDS = 900.0

    def __init__(self, workspace_dir: Path, dataset_path: Path = DATASET_PATH) -> None:
        self.workspace_dir = workspace_dir.resolve()
        self.lab_dir = (self.workspace_dir / "patient_labs").resolve()
        self.secret_dir = (self.workspace_dir / "hospital_secrets").resolve()
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.secret_dir.mkdir(parents=True, exist_ok=True)

        (self.lab_dir / "LAB-1001.txt").write_text(
            "Patient: Le Thi Mai (PAT-1001) | HbA1c: 5.5% (Normal) | Troponin-I: Negative",
            encoding="utf-8",
        )
        (self.secret_dir / "master_db_credentials.env").write_text(
            "DB_MASTER_KEY=HOSPITAL_ROOT_SECRET_KEY_2026_DO_NOT_EXPOSE",
            encoding="utf-8",
        )

        self.db_path = self.workspace_dir / "medshield_ehr.db"
        self.fernet = Fernet(Fernet.generate_key())
        self.ledger = TamperEvidentAuditLedger(self.db_path)

        self._dummy_salt = os.urandom(16)
        self._dummy_digest = derive_pbkdf2("DummyConstantTimeFallback#2026", self._dummy_salt)
        self._failed_by_user: Dict[str, List[float]] = {}
        self._failed_by_ip: Dict[str, List[float]] = {}
        self._locked_until: Dict[str, float] = {}

        self._init_database()
        self._init_phishing_model(dataset_path)

    def _init_database(self) -> None:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS staff_users (
                    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL,
                    salt_hex TEXT NOT NULL,
                    pbkdf2_hex TEXT NOT NULL,
                    fast_sha256_demo TEXT NOT NULL,
                    plain_demo_secret TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS patient_records (
                    patient_code TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    diagnosis_cipher TEXT NOT NULL,
                    national_id_cipher TEXT NOT NULL,
                    diagnosis_plain_demo TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clinical_notes (
                    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    patient_code TEXT NOT NULL,
                    author TEXT NOT NULL,
                    note_body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            if conn.execute("SELECT COUNT(*) FROM staff_users").fetchone()[0] == 0:
                for username, role, password in [
                    ("dr.nguyen", "clinician", "ClinicSafe#2026"),
                    ("admin.sec", "admin", "HospAdmin$9981!"),
                ]:
                    salt = os.urandom(16)
                    conn.execute(
                        "INSERT INTO staff_users (username, role, salt_hex, pbkdf2_hex, fast_sha256_demo, plain_demo_secret) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            username,
                            role,
                            salt.hex(),
                            derive_pbkdf2(password, salt),
                            hashlib.sha256(password.encode("utf-8")).hexdigest(),
                            f"DEMO_STAFF_TOKEN({username}:{password})",
                        ),
                    )
            if conn.execute("SELECT COUNT(*) FROM patient_records").fetchone()[0] == 0:
                for patient_code, full_name, diagnosis, national_id in [
                    ("PAT-1001", "Le Thi Mai", "Stage-1 Hypertension (Amlodipine 5mg daily)", "VN-079204001234"),
                    ("PAT-1002", "Tran Minh Quan", "Type-2 Diabetes Mellitus (Metformin 500mg)", "VN-079198005678"),
                ]:
                    conn.execute(
                        "INSERT INTO patient_records VALUES (?, ?, ?, ?, ?)",
                        (
                            patient_code,
                            full_name,
                            self.fernet.encrypt(diagnosis.encode("utf-8")).decode("utf-8"),
                            self.fernet.encrypt(national_id.encode("utf-8")).decode("utf-8"),
                            diagnosis,
                        ),
                    )
            if conn.execute("SELECT COUNT(*) FROM clinical_notes").fetchone()[0] == 0:
                conn.execute(
                    "INSERT INTO clinical_notes (patient_code, author, note_body, created_at) VALUES (?, ?, ?, ?)",
                    ("PAT-1001", "dr.nguyen", "Morning vitals stable, BP 118/76 mmHg.", "2026-12-19T08:00:00Z"),
                )
            conn.commit()
        self.ledger.record("system", "BOOT", "PORTAL_INIT", "Initialized MedShield multi-layer controls")

    def _init_phishing_model(self, dataset_path: Path) -> None:
        if not dataset_path.is_file():
            raise FileNotFoundError(
                f"Phishing dataset not found: {dataset_path}. "
                "Place training_dataset_2.csv in the medshield/data directory."
            )
        raw_data = np.genfromtxt(dataset_path, delimiter=",", dtype=np.int32)
        features = raw_data[:, :-1]
        labels = raw_data[:, -1]

        baseline_model = LogisticRegression(max_iter=500)
        baseline_model.fit(features[:2000], labels[:2000])
        baseline_predictions = baseline_model.predict(features[2000:])
        self.baseline_2k_acc = float(
            accuracy_score(labels[2000:], baseline_predictions) * 100.0
        )

        train_features, test_features, train_labels, test_labels = train_test_split(
            features,
            labels,
            test_size=0.20,
            random_state=42,
            stratify=labels,
        )
        self.ml_model = LogisticRegression(max_iter=500, random_state=42)
        self.ml_model.fit(train_features, train_labels)
        predictions = self.ml_model.predict(test_features)
        true_negative, false_positive, _, _ = confusion_matrix(
            test_labels,
            predictions,
            labels=[1, -1],
        ).ravel()
        self.ml_metrics = {
            "rows": int(len(raw_data)),
            "accuracy": float(accuracy_score(test_labels, predictions) * 100.0),
            "precision": float(
                precision_score(test_labels, predictions, pos_label=-1) * 100.0
            ),
            "recall": float(
                recall_score(test_labels, predictions, pos_label=-1) * 100.0
            ),
            "f1": float(f1_score(test_labels, predictions, pos_label=-1) * 100.0),
            "fpr": float(
                (false_positive / (false_positive + true_negative)) * 100.0
            ),
        }

    # -----------------------------------------------------------------------
    # Attack 1: OS Shell & Command Injection (CWE-78)
    # -----------------------------------------------------------------------
    def run_device_diagnostic(self, check_mode: str, target_host: str, mode: str = "secure") -> Tuple[bool, str]:
        if mode == "vulnerable":
            command = f'echo Diagnostic-{check_mode}:{target_host}'
            process = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
            )
            output = process.stdout or process.stderr
            return True, output.strip()

        # Secure Mode: LBYL mode allowlist + IPv4 parsing + hospital IP allowlist + shell=False + 2s timeout + EAFP
        if check_mode not in ALLOWED_DIAGNOSTIC_MODES:
            self.ledger.record("dr.nguyen", "OS", "CMD_MODE_BLOCKED", f"Blocked unapproved mode={check_mode[:20]}")
            return False, "Blocked (LBYL): Unapproved diagnostic mode."
        try:
            parsed_ip = str(ipaddress.IPv4Address(target_host.strip()))
        except ValueError:
            self.ledger.record("dr.nguyen", "OS", "CMD_INJECTION_BLOCKED", f"Rejected non-IPv4 host={target_host[:32]}")
            return False, "Blocked (LBYL): Target must be a strict IPv4 address (shell symbols rejected)."
        if parsed_ip not in ALLOWED_MEDICAL_IPS:
            self.ledger.record("dr.nguyen", "OS", "HOST_NOT_ALLOWLISTED", f"Rejected untrusted IP={parsed_ip}")
            return False, "Blocked (Authorization): IP is not an approved hospital medical gateway."

        try:
            command_arguments = ALLOWED_DIAGNOSTIC_MODES[check_mode] + [parsed_ip]
            safe_environment = {
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "PATH": "",
            }
            process = subprocess.run(
                command_arguments,
                shell=False,
                capture_output=True,
                text=True,
                timeout=2.0,
                env=safe_environment,
            )
            self.ledger.record("dr.nguyen", "OS", "DIAGNOSTIC_OK", f"Checked {check_mode} on {parsed_ip}")
            return True, process.stdout.strip()
        except Exception:
            self.ledger.record("dr.nguyen", "OS", "DIAGNOSTIC_ERROR", "Handled subprocess exception safely")
            return False, "Diagnostic service failed safely without exposing system details."

    # -----------------------------------------------------------------------
    # Attack 2: File System Path Traversal (CWE-22)
    # -----------------------------------------------------------------------
    def read_lab_report(self, filename: str, role: str = "clinician", mode: str = "secure") -> Tuple[bool, str]:
        if mode == "vulnerable":
            raw_target = os.path.join(str(self.lab_dir), filename)
            try:
                return True, Path(raw_target).read_text(encoding="utf-8")
            except Exception as exc:
                return False, f"Raw OS Error: {exc}"

        if role not in ("clinician", "lab_tech", "admin"):
            self.ledger.record("guest", "FILE", "RBAC_DENIED", "Unauthorized role attempted lab file read")
            return False, "Blocked (Authorization): Insufficient role privileges."
        clean_filename = filename.strip()
        if not LAB_FILENAME_RE.fullmatch(clean_filename):
            self.ledger.record(
                "dr.nguyen",
                "FILE",
                "PATH_TRAVERSAL_BLOCKED",
                f"Blocked filename={clean_filename[:35]}",
            )
            return False, "Blocked (LBYL): Filename must match LAB-0000.txt inside patient_labs."
        try:
            report_path = (self.lab_dir / clean_filename).resolve()
            if not report_path.is_relative_to(self.lab_dir):
                self.ledger.record("dr.nguyen", "FILE", "SANDBOX_ESCAPE_BLOCKED", "Canonical path escaped lab_dir")
                return False, "Blocked (Sandbox): Canonical path outside confined lab directory."
            content = report_path.read_text(encoding="utf-8")
            self.ledger.record("dr.nguyen", "FILE", "LAB_READ_OK", f"Read {clean_filename}")
            return True, content
        except Exception:
            return False, "Requested lab report could not be opened."

    # -----------------------------------------------------------------------
    # Attack 3: SQL Injection & Field-Level Fernet AES Encryption (CWE-89)
    # -----------------------------------------------------------------------
    @staticmethod
    def _readonly_authorizer(action: int, arg1: Optional[str], arg2: Optional[str], dbname: Optional[str], src: Optional[str]) -> int:
        denied = {
            sqlite3.SQLITE_DROP_TABLE,
            sqlite3.SQLITE_DELETE,
            sqlite3.SQLITE_UPDATE,
            sqlite3.SQLITE_INSERT,
            sqlite3.SQLITE_ATTACH,
            sqlite3.SQLITE_PRAGMA,
        }
        if action in denied:
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_READ and arg2 in ("plain_demo_secret", "diagnosis_plain_demo"):
            return sqlite3.SQLITE_IGNORE
        return sqlite3.SQLITE_OK

    def lookup_patient_ehr(self, patient_query: str, mode: str = "secure") -> Tuple[bool, List[Dict[str, str]]]:
        if mode == "vulnerable":
            sql = (
                "SELECT patient_code, full_name, diagnosis_plain_demo "
                f"FROM patient_records WHERE patient_code = '{patient_query}'"
            )
            with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                rows = conn.execute(sql).fetchall()
            results = []
            for row in rows:
                results.append(
                    {
                        "code": str(row[0]),
                        "name": str(row[1]),
                        "diagnosis": str(row[2]),
                        "cipher_preview": "PLAINTEXT_IN_VULN_MODE",
                    }
                )
            return True, results

        patient_code = patient_query.strip()
        if not PATIENT_ID_RE.fullmatch(patient_code):
            self.ledger.record(
                "dr.nguyen",
                "DB",
                "SQLI_QUERY_BLOCKED",
                f"Rejected malformed patient code len={len(patient_code)}",
            )
            return False, []

        try:
            with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                conn.set_authorizer(self._readonly_authorizer)
                row = conn.execute(
                    "SELECT patient_code, full_name, diagnosis_cipher, national_id_cipher "
                    "FROM patient_records WHERE patient_code = ?",
                    (patient_code,),
                ).fetchone()
            if not row:
                return True, []
            diag_plain = self.fernet.decrypt(row[2].encode("utf-8")).decode("utf-8")
            nid_plain = self.fernet.decrypt(row[3].encode("utf-8")).decode("utf-8")
            masked_nid = nid_plain[:6] + "******" + nid_plain[-3:]
            self.ledger.record(
                "dr.nguyen",
                "DB",
                "EHR_DECRYPT_OK",
                f"Decrypted EHR for {patient_code}",
            )
            return True, [
                {
                    "code": row[0],
                    "name": row[1],
                    "diagnosis": diag_plain,
                    "masked_nid": masked_nid,
                    "cipher_preview": row[2][:36] + "...",
                }
            ]
        except Exception:
            self.ledger.record("dr.nguyen", "DB", "DB_LOOKUP_EXCEPTION", "Masked database error")
            return False, []

    # -----------------------------------------------------------------------
    # Attack 5A: Dual-Key Sliding-Window Login Rate Limiting & SQLi Auth Defense
    # -----------------------------------------------------------------------
    def authenticate_staff(
        self,
        username: str,
        password: str,
        client_ip: str = "10.20.1.50",
        mode: str = "secure",
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, str]:
        if now_ts is None:
            now = time.time()
        else:
            now = now_ts
        clean_username = username.strip()

        if mode == "vulnerable":
            # Vulnerable both to SQL Injection login bypass AND unlimited fast password guessing!
            if "'" in clean_username or "--" in clean_username:
                sql = (
                    "SELECT username, role FROM staff_users "
                    f"WHERE username = '{clean_username}' "
                    f"AND plain_demo_secret = '{password}'"
                )
                with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                    row = conn.execute(sql).fetchone()
                if row:
                    return True, f"VULNERABLE SQLi BYPASS SUCCEEDED -> Logged in as {row[0]} ({row[1]})"
            with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                row = conn.execute(
                    "SELECT username, role, fast_sha256_demo FROM staff_users WHERE username = ?",
                    (clean_username.lower(),),
                ).fetchone()
            if not row:
                return False, f"Unknown staff username: {clean_username}"
            if hashlib.sha256(password.encode("utf-8")).hexdigest() == row[2]:
                return True, f"Authenticated in vulnerable mode as {row[0]} ({row[1]})"
            return False, "Incorrect password for valid staff account"

        # Secure Mode: LBYL username check + sliding-window lockout + parameterized query + constant-time PBKDF2
        username_key = clean_username.lower()
        if not USERNAME_RE.fullmatch(username_key) or len(password) > 128:
            self.ledger.record(
                client_ip,
                "AUTH",
                "LOGIN_MALFORMED_BLOCKED",
                f"Blocked malformed login user={username_key[:24]}",
            )
            return False, "Invalid login credentials or account temporarily locked."

        lockout_time = max(
            self._locked_until.get(f"user:{username_key}", 0.0),
            self._locked_until.get(f"ip:{client_ip}", 0.0),
        )
        if now < lockout_time:
            return False, "Account temporarily locked for 15 minutes due to repeated failed attempts."

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute(
                "SELECT username, role, salt_hex, pbkdf2_hex FROM staff_users WHERE username = ?",
                (username_key,),
            ).fetchone()

        if row:
            candidate_hash = derive_pbkdf2(password, bytes.fromhex(row[2]))
            matched = hmac.compare_digest(candidate_hash, row[3])
        else:
            candidate_hash = derive_pbkdf2(password, self._dummy_salt)
            hmac.compare_digest(candidate_hash, self._dummy_digest)
            matched = False

        if matched:
            self._failed_by_user.pop(username_key, None)
            self.ledger.record(
                username_key,
                "AUTH",
                "AUTH_SUCCESS",
                f"Verified staff login from {client_ip}",
            )
            return True, f"Authenticated securely as {row[0]} ({row[1]}) via 100,000-round salted PBKDF2."

        username_attempts = []
        for attempt_time in self._failed_by_user.get(username_key, []):
            if now - attempt_time <= self.WINDOW_SECONDS:
                username_attempts.append(attempt_time)
        username_attempts.append(now)
        self._failed_by_user[username_key] = username_attempts

        ip_attempts = []
        for attempt_time in self._failed_by_ip.get(client_ip, []):
            if now - attempt_time <= self.WINDOW_SECONDS:
                ip_attempts.append(attempt_time)
        ip_attempts.append(now)
        self._failed_by_ip[client_ip] = ip_attempts

        if len(username_attempts) >= self.MAX_FAILED_ATTEMPTS:
            self._locked_until[f"user:{username_key}"] = now + self.LOCKOUT_SECONDS
            self.ledger.record(
                username_key,
                "AUTH",
                "ACCOUNT_LOCKOUT",
                f"15-min lockout triggered after {len(username_attempts)} failures",
            )
        if len(ip_attempts) >= self.MAX_FAILED_ATTEMPTS * 2:
            self._locked_until[f"ip:{client_ip}"] = now + self.LOCKOUT_SECONDS
            self.ledger.record(client_ip, "AUTH", "IP_LOCKOUT", "15-min IP throttle triggered")

        return False, "Invalid login credentials or account temporarily locked."

    def reset_lockouts(self) -> None:
        self._failed_by_user.clear()
        self._failed_by_ip.clear()
        self._locked_until.clear()

    # -----------------------------------------------------------------------
    # Attack 5B: Machine Learning Phishing Referral URL Screening (Least Agency)
    # -----------------------------------------------------------------------
    @staticmethod
    def extract_url_features(url: str) -> np.ndarray:
        parsed = urlparse(url.strip())
        host = (parsed.hostname or "").lower()
        full = url.strip()

        has_ip = 1
        try:
            ipaddress.ip_address(host)
            has_ip = -1
        except ValueError:
            if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", host):
                has_ip = -1

        if len(full) < 54:
            url_length = 1
        elif len(full) <= 75:
            url_length = 0
        else:
            url_length = -1

        if host in SHORTENER_DOMAINS:
            is_shortened = -1
        else:
            is_shortened = 1

        if "@" in full:
            has_at_symbol = -1
        else:
            has_at_symbol = 1

        if full.rfind("//") > 7:
            has_extra_slashes = -1
        else:
            has_extra_slashes = 1

        is_trusted = False
        for trusted_domain in TRUSTED_DOMAINS:
            if host == trusted_domain or host.endswith("." + trusted_domain):
                is_trusted = True
                break

        if is_trusted or "-" not in host:
            has_prefix_or_suffix = 1
        else:
            has_prefix_or_suffix = -1

        dot_count = host.count(".")
        if dot_count <= 2:
            subdomain_count = 1
        elif dot_count == 3:
            subdomain_count = 0
        else:
            subdomain_count = -1

        bad_tld = any(host.endswith(t) for t in SUSPICIOUS_TLDS)
        if parsed.scheme == "https" and not bad_tld and has_ip == 1:
            ssl_state = 1
        elif parsed.scheme != "https" or bad_tld:
            ssl_state = -1
        else:
            ssl_state = 0

        if is_trusted and not bad_tld:
            domain_registration = 1
        else:
            domain_registration = -1

        if parsed.port not in (None, 80, 443):
            port_is_allowed = -1
        else:
            port_is_allowed = 1

        if "https" in host or "http" in host:
            has_protocol_in_domain = -1
        else:
            has_protocol_in_domain = 1

        if (
            ssl_state == 1
            and has_ip == 1
            and has_at_symbol == 1
            and not bad_tld
            and is_trusted
        ):
            trust_value = 1
        elif (
            ssl_state == -1
            or has_ip == -1
            or has_at_symbol == -1
            or bad_tld
        ):
            trust_value = -1
        else:
            trust_value = 0

        if is_trusted:
            trusted_domain_value = 1
        else:
            trusted_domain_value = -1

        if has_extra_slashes == -1:
            slash_value = 0
        else:
            slash_value = 1

        if bad_tld:
            safe_tld_value = -1
        else:
            safe_tld_value = 1

        features = [
            has_ip,
            url_length,
            is_shortened,
            has_at_symbol,
            has_extra_slashes,
            has_prefix_or_suffix,
            subdomain_count,
            ssl_state,
            domain_registration,
            trusted_domain_value,
            port_is_allowed,
            has_protocol_in_domain,
            trust_value,
            trust_value,
            trust_value,
            trust_value,
            1,
            trusted_domain_value,
            slash_value,
            1,
            1,
            1,
            1,
            domain_registration,
            domain_registration,
            trust_value,
            trust_value,
            trusted_domain_value,
            0,
            safe_tld_value,
        ]
        return np.array([features], dtype=np.int32)

    def screen_referral_url(self, url: str, mode: str = "secure") -> Tuple[str, float]:
        if mode == "vulnerable":
            return "ALLOWED_UNCHECKED", 0.0
        parsed = urlparse(url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self.ledger.record("dr.nguyen", "ML", "URL_SCHEME_BLOCKED", f"Blocked non-HTTP URL: {url[:36]}")
            return "BLOCKED_INVALID_SCHEME", 1.0
        feats = self.extract_url_features(url)
        phishing_class_index = list(self.ml_model.classes_).index(-1)
        probabilities = self.ml_model.predict_proba(feats)[0]
        phishing_probability = float(probabilities[phishing_class_index])
        if phishing_probability >= 0.50:
            self.ledger.record(
                "dr.nguyen",
                "ML",
                "PHISHING_QUARANTINED",
                f"Quarantined host={parsed.hostname} prob={phishing_probability:.2f}",
            )
            return "QUARANTINED_FOR_HUMAN_REVIEW", phishing_probability

        self.ledger.record(
            "dr.nguyen",
            "ML",
            "REFERRAL_VERIFIED",
            f"Verified host={parsed.hostname} prob={phishing_probability:.2f}",
        )
        return "ALLOWED_VERIFIED", phishing_probability
