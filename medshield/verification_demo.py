"""Run the end-to-end before-and-after security demonstration."""

from __future__ import annotations

import contextlib
import sqlite3
import tempfile
from pathlib import Path

from .security_engine import MedShieldEngine
from .web_app import create_unified_flask_app


def run_full_automated_demo() -> None:
    print("=" * 80)
    print("MEDSHIELD HOSPITAL EHR PORTAL - UNIFIED 5-ATTACK DEFENSE-IN-DEPTH VERIFICATION")
    print("=" * 80)

    with tempfile.TemporaryDirectory() as temporary_directory:
        engine = MedShieldEngine(Path(temporary_directory))
        app = create_unified_flask_app(engine)
        client = app.test_client()

        # 1. Attack 1: OS Shell & Command Injection
        _, vulnerable_output = engine.run_device_diagnostic(
            "heartbeat",
            "10.20.1.10 & echo EXPLOITED_SHELL_RCE",
            mode="vulnerable",
        )
        secure_attack_allowed, secure_attack_output = engine.run_device_diagnostic(
            "heartbeat",
            "10.20.1.10 & echo EXPLOITED_SHELL_RCE",
            mode="secure",
        )
        valid_device_allowed, valid_device_output = engine.run_device_diagnostic(
            "heartbeat",
            "10.20.1.10",
            mode="secure",
        )
        assert "EXPLOITED_SHELL_RCE" in vulnerable_output
        assert not secure_attack_allowed
        assert valid_device_allowed
        print(
            f"[1. OS Command Injection]  Vulnerable: RCE Executed | "
            f"Secure: {secure_attack_output} | Valid IP: {valid_device_output}"
        )

        # 2. Attack 2: Folder Path Traversal
        _, vulnerable_file_content = engine.read_lab_report(
            "../hospital_secrets/master_db_credentials.env",
            mode="vulnerable",
        )
        secure_attack_allowed, secure_file_message = engine.read_lab_report(
            "../hospital_secrets/master_db_credentials.env",
            mode="secure",
        )
        valid_file_allowed, _ = engine.read_lab_report(
            "LAB-1001.txt",
            mode="secure",
        )
        assert "HOSPITAL_ROOT_SECRET_KEY" in vulnerable_file_content
        assert not secure_attack_allowed
        assert valid_file_allowed
        print(
            f"[2. Folder Path Traversal] Vulnerable: Master Key Leaked | "
            f"Secure: {secure_file_message}"
        )

        # 3. Attack 3: SQL Injection & Fernet AES Field Encryption
        vulnerable_login_allowed, _ = engine.authenticate_staff(
            "admin.sec' OR '1'='1' --",
            "anything",
            mode="vulnerable",
        )
        secure_login_allowed, _ = engine.authenticate_staff(
            "admin.sec' OR '1'='1' --",
            "anything",
            mode="secure",
        )
        _, vulnerable_union_rows = engine.lookup_patient_ehr(
            "PAT-0000' UNION SELECT username, role, plain_demo_secret FROM staff_users --", mode="vulnerable"
        )
        secure_union_allowed, _ = engine.lookup_patient_ehr(
            "PAT-0000' UNION SELECT username, role, plain_demo_secret FROM staff_users --", mode="secure"
        )
        patient_lookup_succeeded, patient_rows = engine.lookup_patient_ehr(
            "PAT-1001",
            mode="secure",
        )
        assert vulnerable_login_allowed
        assert not secure_login_allowed
        assert len(vulnerable_union_rows) >= 2
        assert not secure_union_allowed
        assert patient_lookup_succeeded
        print(
            f"[3. SQLi & Fernet AES]     Vulnerable: Auth Bypassed & "
            f"{len(vulnerable_union_rows)} Staff Rows Dumped | "
            f"Secure: SQLi Blocked, AES Decrypted ({patient_rows[0]['masked_nid']})"
        )

        # 4. Attack 4: Stored, Reflected, and DOM-Based XSS in Flask
        xss_q = "<script>alert(document.cookie)</script>"
        vulnerable_response = client.get(
            "/",
            query_string={"mode": "vulnerable", "q": xss_q},
        )
        secure_response = client.get(
            "/",
            query_string={"mode": "secure", "q": xss_q},
        )
        vulnerable_page = vulnerable_response.get_data(as_text=True)
        secure_page = secure_response.get_data(as_text=True)
        assert xss_q in vulnerable_page
        assert secure_response.status_code == 400
        assert xss_q not in secure_page
        content_security_policy = secure_response.headers.get(
            "Content-Security-Policy",
            "",
        )
        assert "script-src 'self' 'nonce-" in content_security_policy
        set_cookie_headers = "\n".join(secure_response.headers.getlist("Set-Cookie"))
        assert "HttpOnly" in set_cookie_headers
        assert 'data-mode="vulnerable"' in vulnerable_page
        assert 'data-mode="secure"' in secure_page
        assert "base.css" in secure_page
        assert "console.js" in secure_page

        secure_mode_page = client.get("/secure")
        vulnerable_mode_page = client.get("/vulnerable")
        rejected_host_page = client.get(
            "/",
            headers={"Host": "127.0.0.1:5000"},
        )
        secure_mode_html = secure_mode_page.get_data(as_text=True)
        vulnerable_mode_html = vulnerable_mode_page.get_data(as_text=True)
        assert 'data-mode="secure"' in secure_mode_html
        assert 'href="/vulnerable"' in secure_mode_html
        assert "Content-Security-Policy" in secure_mode_page.headers
        assert 'data-mode="vulnerable"' in vulnerable_mode_html
        assert 'href="/secure"' in vulnerable_mode_html
        assert "Content-Security-Policy" not in vulnerable_mode_page.headers
        assert rejected_host_page.status_code == 400
        assert "http://localhost:5000/" in rejected_host_page.get_data(as_text=True)

        script_response = client.get("/static/js/console.js")
        assert script_response.status_code == 200
        stylesheet_names = (
            "base.css",
            "header.css",
            "cards.css",
            "forms.css",
            "tables.css",
            "mobile.css",
        )
        for stylesheet_name in stylesheet_names:
            stylesheet_response = client.get(f"/static/css/{stylesheet_name}")
            assert stylesheet_response.status_code == 200
        browser_script = script_response.get_data(as_text=True)
        assert "wardBanner.innerHTML" in browser_script
        assert "wardBanner.textContent" in browser_script
        print("[4. Flask XSS (3 Vectors)] Vulnerable: Raw Script & Cookie Exposed | Secure: Escaped + Nonce CSP + HttpOnly + textContent")

        # 5. Attack 5: Login Rate Limiting & ML Phishing Referral Classifier
        with client.session_transaction() as sess:
            csrf_token = sess["csrf_token"]
        vulnerable_burst_result = client.post(
            "/action/bruteforce?mode=vulnerable",
            data={"csrf_token": csrf_token},
        ).get_data(as_text=True)
        secure_burst_result = client.post(
            "/action/bruteforce?mode=secure",
            data={"csrf_token": csrf_token},
        ).get_data(as_text=True)
        assert "COMPROMISED" in vulnerable_burst_result
        assert "BLOCKED" in secure_burst_result

        phish_url = "http://198.51.100.42/@login-medshield-verify.tk/reset"
        vulnerable_decision, _ = engine.screen_referral_url(
            phish_url,
            mode="vulnerable",
        )
        suspicious_decision, phishing_probability = engine.screen_referral_url(
            phish_url,
            mode="secure",
        )
        trusted_decision, _ = engine.screen_referral_url(
            "https://moh.gov.vn/clinical-guidelines/2026",
            mode="secure",
        )
        assert vulnerable_decision == "ALLOWED_UNCHECKED"
        assert suspicious_decision == "QUARANTINED_FOR_HUMAN_REVIEW"
        assert trusted_decision == "ALLOWED_VERIFIED"
        model_metrics = engine.ml_metrics
        print(
            f"[5. Auth Lock & ML Phish]  Vulnerable: Cracked at #18 & Phish Allowed | "
            f"Secure: 25/25 Guesses Locked, Phish Quarantined "
            f"(prob={phishing_probability:.2f}, Acc={model_metrics['accuracy']:.2f}%)"
        )

        # 6. Novel Contribution: SHA3-256 + RSA-2048 Tamper-Evident Audit Ledger
        chain_valid_before, message_before, entry_count = engine.ledger.verify_chain()
        assert chain_valid_before
        assert entry_count >= 8
        with contextlib.closing(sqlite3.connect(engine.db_path)) as conn:
            conn.execute("UPDATE audit_ledger SET detail = 'FORGED_ENTRY' WHERE seq_id = 2")
            conn.commit()
        chain_valid_after, message_after, _ = engine.ledger.verify_chain()
        assert not chain_valid_after
        assert "seq_id=2" in message_after
        print(f"[6. Signed Audit Ledger]   Before Edit: {message_before}")
        print(f"                           After Edit : {message_after}")
        print("=" * 80)
        print("ALL 5 SECURITY LAYERS & CRYPTOGRAPHIC AUDIT CHECKS PASSED 100%.")
