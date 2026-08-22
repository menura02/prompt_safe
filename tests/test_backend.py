"""
GenAI Prompt Guard - Root Test Wrapper for Backend Subsystem & Integration Tests
Delegates to / imports from backend.tests.test_backend.
"""
import sys
from pathlib import Path

# Ensure root and backend directories are in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.tests.test_backend import (
    temp_environment,
    TestEncryptionSubsystem,
    TestDatabaseAuditStore,
    TestFastAPIServerEndpoints,
)

__all__ = [
    "temp_environment",
    "TestEncryptionSubsystem",
    "TestDatabaseAuditStore",
    "TestFastAPIServerEndpoints",
]
