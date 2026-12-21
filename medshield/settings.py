"""Project paths and validation constants shared by MedShield modules."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Dict, List

# Keep data paths relative to this package, not to a developer's computer.
PACKAGE_DIR = Path(__file__).resolve().parent
DATASET_PATH = PACKAGE_DIR / "data" / "training_dataset_2.csv"

# Each allowed command is a fixed list of arguments, not a shell command string.
ALLOWED_DIAGNOSTIC_MODES: Dict[str, List[str]] = {
    "heartbeat": [sys.executable, "-c", "import sys; print(f'IoT-Gateway-OK:{sys.argv[1]}')"],
    "port_check": [sys.executable, "-c", "import sys; print(f'Port-443-TLS-Active:{sys.argv[1]}')"],
}
ALLOWED_MEDICAL_IPS = {"10.20.1.10", "10.20.1.11", "127.0.0.1"}

# These patterns define which user-provided values are accepted.
LAB_FILENAME_RE = re.compile(r"^LAB-[0-9]{4}\.txt$")
PATIENT_ID_RE = re.compile(r"^PAT-[0-9]{4}$")
USERNAME_RE = re.compile(r"^[a-z]{2,12}[._][a-z]{2,20}$")
SEARCH_QUERY_RE = re.compile(r"^[A-Za-z0-9\-\s]{1,40}$")
XSS_TAG_RE = re.compile(
    r"(<\s*/?\s*(script|iframe|svg|img|object|embed|body|meta|link)\b|"
    r"on[a-z]{2,20}\s*=|javascript\s*:|data\s*:\s*text/html)",
    re.IGNORECASE,
)
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly"}
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"}
TRUSTED_DOMAINS = {"medshield-hospital.org", "portal.medshield-hospital.org", "who.int", "moh.gov.vn"}
