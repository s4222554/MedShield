"""MedShield hospital EHR security demonstration package."""

from .audit_log import TamperEvidentAuditLedger
from .password_hashing import derive_pbkdf2
from .security_engine import MedShieldEngine
from .settings import DATASET_PATH
from .web_app import create_unified_flask_app

__all__ = [
    "DATASET_PATH",
    "MedShieldEngine",
    "TamperEvidentAuditLedger",
    "create_unified_flask_app",
    "derive_pbkdf2",
]

__version__ = "1.0.0"
