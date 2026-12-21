"""Flask routes and HTTP security headers for the demonstration console."""

from __future__ import annotations

import contextlib
import html
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from flask import Flask, Response, g, make_response, render_template, request, session

from .security_engine import MedShieldEngine
from .settings import PATIENT_ID_RE, SEARCH_QUERY_RE, XSS_TAG_RE


def create_unified_flask_app(engine: MedShieldEngine) -> Flask:
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )

    @app.before_request
    def _prepare_request() -> Optional[Response]:
        request_host = request.host.split(":", 1)[0].lower()
        if request_host != "localhost":
            return make_response(
                "Open MedShield at http://localhost:5000/.",
                400,
            )
        g.csp_nonce = secrets.token_urlsafe(16)
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(24)
        return None

    @app.after_request
    def _apply_headers(resp: Response) -> Response:
        if request.path == "/vulnerable":
            mode = "vulnerable"
        elif request.path == "/secure":
            mode = "secure"
        else:
            mode = request.args.get("mode", "secure").lower()
        if mode != "vulnerable":
            nonce = getattr(g, "csp_nonce", "")
            resp.headers["Content-Security-Policy"] = (
                f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; "
                f"style-src 'self' 'nonce-{nonce}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
            )
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["X-Frame-Options"] = "DENY"
            resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    def _render_console(
        mode: str,
        action_result: Optional[str] = None,
        allow_raw_echo: bool = False,
        status_code: int = 200,
    ) -> Response:
        with contextlib.closing(sqlite3.connect(engine.db_path)) as conn:
            notes = conn.execute(
                "SELECT patient_code, author, note_body FROM clinical_notes ORDER BY note_id DESC LIMIT 4"
            ).fetchall()
        if mode != "vulnerable":
            safe_notes = []
            for patient_code, author, note_body in notes:
                escaped_body = html.escape(note_body, quote=True)
                safe_notes.append((patient_code, author, escaped_body))
            notes = safe_notes
        _, chain_msg, _ = engine.ledger.verify_chain()
        resp = make_response(
            render_template(
                "pages/home.html",
                mode=mode,
                ml=engine.ml_metrics,
                action_result=action_result,
                allow_raw_echo=allow_raw_echo,
                notes=notes,
                audit_rows=engine.ledger.recent_entries(6),
                chain_status=chain_msg,
                csrf_token=session["csrf_token"],
                csp_nonce=g.csp_nonce,
            ),
            status_code,
        )
        resp.set_cookie(
            "medshield_clinician_sid",
            "CLINICIAN-SESSION-9941",
            httponly=(mode != "vulnerable"),
            samesite="Strict" if mode != "vulnerable" else "Lax",
        )
        return resp

    def _verify_csrf(mode: str) -> bool:
        if mode == "vulnerable":
            return True
        tok = request.form.get("csrf_token", "")
        return secrets.compare_digest(tok, session.get("csrf_token", ""))

    def _show_console(mode: str) -> Response:
        q = request.args.get("q", "")
        if not q:
            return _render_console(mode)
        if mode == "vulnerable":
            return _render_console(mode, f"Reflected Search Filter: {q}", allow_raw_echo=True)
        if not SEARCH_QUERY_RE.fullmatch(q.strip()):
            engine.ledger.record("dr.nguyen", "WEB", "REFLECTED_XSS_BLOCKED", f"Blocked unsafe search len={len(q)}")
            return _render_console(
                mode,
                "Blocked (LBYL + Output Escaping): Search allows letters, "
                "digits, spaces, and hyphens only.",
                status_code=400,
            )
        return _render_console(mode, f"Verified Search Filter: {q.strip()}")

    @app.route("/", methods=["GET"])
    def index() -> Response:
        mode = request.args.get("mode", "secure").lower()
        return _show_console(mode)

    @app.route("/secure", methods=["GET"])
    def secure_mode() -> Response:
        return _show_console("secure")

    @app.route("/vulnerable", methods=["GET"])
    def vulnerable_mode() -> Response:
        return _show_console("vulnerable")

    @app.route("/action/os", methods=["POST"])
    def action_os() -> Response:
        mode = request.args.get("mode", "secure").lower()
        if not _verify_csrf(mode):
            return make_response("CSRF token rejected.", 403)
        ok, out = engine.run_device_diagnostic("heartbeat", request.form.get("target_host", ""), mode=mode)
        if ok or mode == "vulnerable":
            status_code = 200
        else:
            status_code = 400
        return _render_console(mode, f"OS Device Check -> {out}", status_code=status_code)

    @app.route("/action/file", methods=["POST"])
    def action_file() -> Response:
        mode = request.args.get("mode", "secure").lower()
        if not _verify_csrf(mode):
            return make_response("CSRF token rejected.", 403)
        ok, out = engine.read_lab_report(request.form.get("filename", ""), role="clinician", mode=mode)
        if ok or mode == "vulnerable":
            status_code = 200
        else:
            status_code = 400
        return _render_console(mode, f"Lab File Reader -> {out}", status_code=status_code)

    @app.route("/action/sqli", methods=["POST"])
    def action_sqli() -> Response:
        mode = request.args.get("mode", "secure").lower()
        if not _verify_csrf(mode):
            return make_response("CSRF token rejected.", 403)
        ok, rows = engine.lookup_patient_ehr(request.form.get("patient_query", ""), mode=mode)
        if not ok:
            return _render_console(
                mode,
                "Blocked (LBYL + Parameterized SQLite + Read-Only Authorizer): "
                "Malformed patient query rejected.",
                status_code=400,
            )
        return _render_console(mode, f"SQLite EHR Result ({len(rows)} row(s)): {rows}")

    @app.route("/action/note", methods=["POST"])
    def action_note() -> Response:
        mode = request.args.get("mode", "secure").lower()
        if not _verify_csrf(mode):
            engine.ledger.record("dr.nguyen", "WEB", "CSRF_BLOCKED", "Missing/invalid CSRF token")
            return make_response("CSRF token rejected.", 403)
        pcode = request.form.get("patient_code", "PAT-1001").strip()
        body = request.form.get("note_body", "").strip()
        if mode != "vulnerable":
            if not PATIENT_ID_RE.fullmatch(pcode) or not body or len(body) > 400 or XSS_TAG_RE.search(body):
                engine.ledger.record("dr.nguyen", "WEB", "STORED_XSS_BLOCKED", f"Blocked script markup for {pcode[:12]}")
                return _render_console(
                    mode,
                    "Blocked (LBYL): Active HTML or script tags are prohibited "
                    "in clinical notes.",
                    status_code=400,
                )
        with contextlib.closing(sqlite3.connect(engine.db_path)) as conn:
            conn.execute(
                "INSERT INTO clinical_notes (patient_code, author, note_body, created_at) VALUES (?, ?, ?, ?)",
                (pcode, "dr.nguyen", body, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
            )
            conn.commit()
        engine.ledger.record("dr.nguyen", "WEB", "NOTE_SAVED", f"Saved clinical note for {pcode}")
        return _render_console(mode, "Clinical note stored.")

    @app.route("/action/bruteforce", methods=["POST"])
    def action_bruteforce() -> Response:
        mode = request.args.get("mode", "secure").lower()
        if not _verify_csrf(mode):
            return make_response("CSRF token rejected.", 403)
        engine.reset_lockouts()
        guesses = []
        for guess_number in range(1, 18):
            guesses.append(f"WrongPass#{guess_number:02d}!")
        guesses.append("ClinicSafe#2026")
        for guess_number in range(19, 26):
            guesses.append(f"Extra#{guess_number:02d}!")

        cracked_at = None
        for guess_number, password in enumerate(guesses, start=1):
            ok, _ = engine.authenticate_staff(
                "dr.nguyen",
                password,
                f"198.51.100.{guess_number}",
                mode=mode,
                now_ts=5000.0 + guess_number,
            )
            if ok:
                cracked_at = guess_number
                break
        engine.reset_lockouts()
        if cracked_at:
            return _render_console(
                mode,
                f"COMPROMISED: Credential stuffing cracked dr.nguyen "
                f"password on guess #{cracked_at}!",
            )
        return _render_console(
            mode,
            "BLOCKED: Account locked after 5 failed attempts (all 25 "
            "rotating-IP guesses stopped, including valid password at #18).",
        )

    @app.route("/action/phish", methods=["POST"])
    def action_phish() -> Response:
        mode = request.args.get("mode", "secure").lower()
        if not _verify_csrf(mode):
            return make_response("CSRF token rejected.", 403)
        url = request.form.get("referral_url", "")
        decision, prob = engine.screen_referral_url(url, mode=mode)
        return _render_console(
            mode,
            f"ML Referral URL Decision: {decision} "
            f"(Phishing probability = {prob:.3f})",
        )

    @app.route("/action/verify_log", methods=["POST"])
    def action_verify_log() -> Response:
        mode = request.args.get("mode", "secure").lower()
        ok, msg, _ = engine.ledger.verify_chain()
        return _render_console(mode, f"Audit Chain Verification -> {msg}")

    @app.route("/action/tamper_log", methods=["POST"])
    def action_tamper_log() -> Response:
        mode = request.args.get("mode", "secure").lower()
        with contextlib.closing(sqlite3.connect(engine.db_path)) as conn:
            conn.execute("UPDATE audit_ledger SET detail = 'FORGED_BY_INSIDER_CLEARED' WHERE seq_id = 1")
            conn.commit()
        ok, msg, _ = engine.ledger.verify_chain()
        return _render_console(mode, f"Simulated SQLite Insider Edit -> {msg}", status_code=200)

    return app
