"""Command-line entry point for the MedShield demo and local web console."""

from __future__ import annotations

import argparse
import logging
import tempfile
from pathlib import Path
from typing import List, Optional

from .security_engine import MedShieldEngine
from .verification_demo import run_full_automated_demo
from .web_app import create_unified_flask_app
from werkzeug.serving import make_server


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the MedShield security verification demo or local web console."
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start the interactive web console on the loopback interface.",
    )
    options = parser.parse_args(argv)

    if options.serve:
        live_dir = Path(tempfile.gettempdir()) / "medshield_live_demo"
        live_engine = MedShieldEngine(live_dir)
        live_app = create_unified_flask_app(live_engine)
        logging.getLogger("werkzeug").setLevel(logging.WARNING)
        server = make_server("localhost", 5000, live_app, threaded=True)
        print(
            "MedShield web app is running.\n"
            "Open your browser and go to:\n"
            "http://localhost:5000/\n"
            "Press Ctrl+C to stop the app.",
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    run_full_automated_demo()
    return 0
