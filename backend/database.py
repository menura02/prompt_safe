"""
GenAI Prompt Guard - SQLite Audit Store Module
Manages incident persistence, field-level AES-256 encryption, queries, and analytics.
"""

import os
import json
import sqlite3
import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Union, List, Dict, Any

from encryption import encrypt_text, decrypt_text

logger = logging.getLogger("prompt_guard.database")

DEFAULT_DB_PATH = Path(__file__).parent / "prompt_guard.db"


def get_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve database path from argument, environment variable, or default location."""
    if db_path:
        return Path(db_path)
    env_path = os.getenv("PROMPT_GUARD_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def get_connection(db_path: Optional[Union[str, Path]] = None) -> sqlite3.Connection:
    """Create a thread-safe connection to SQLite database with WAL and Row factory."""
    resolved_path = get_db_path(db_path)
    resolved_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(resolved_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[Union[str, Path]] = None) -> None:
    """
    Initialize SQLite audit database schema and required indexes.
    """
    conn = get_connection(db_path)
    try:
        with conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    site TEXT NOT NULL,
                    original_prompt TEXT,
                    violations TEXT,
                    risk_score REAL NOT NULL,
                    action TEXT NOT NULL,
                    justification TEXT,
                    redacted_prompt TEXT
                );
            """)

            conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp DESC);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_action ON incidents(action);")

        logger.info(f"Database initialized successfully at {get_db_path(db_path)}")
    finally:
        conn.close()


def log_incident(
    site: str,
    original_prompt: Optional[str],
    violations: Union[List[Dict[str, Any]], str, None],
    risk_score: float,
    action: str,
    justification: Optional[str] = None,
    redacted_prompt: Optional[str] = None,
    timestamp: Optional[str] = None,
    db_path: Optional[Union[str, Path]] = None
) -> int:
    """
    Encrypt sensitive fields and record a new incident in the audit store.
    Returns the generated integer incident ID.
    """
    if timestamp is None or not str(timestamp).strip():
        timestamp = datetime.now(timezone.utc).isoformat()

    action_clean = action.upper().strip() if action else "BLOCKED"

    # Field-level AES-256 encryption for raw prompt and justification
    enc_prompt = encrypt_text(original_prompt) if original_prompt is not None else None
    enc_justification = encrypt_text(justification) if justification is not None else None

    # Violations JSON serialization
    if isinstance(violations, (list, dict)):
        violations_str = json.dumps(violations, ensure_ascii=False)
    elif violations is None:
        violations_str = "[]"
    else:
        violations_str = str(violations)

    conn = get_connection(db_path)
    try:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO incidents (
                    timestamp, site, original_prompt, violations,
                    risk_score, action, justification, redacted_prompt
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    timestamp,
                    site,
                    enc_prompt,
                    violations_str,
                    float(risk_score),
                    action_clean,
                    enc_justification,
                    redacted_prompt
                )
            )
            incident_id = cursor.lastrowid
            logger.info(f"Logged incident #{incident_id} ({site}, {action_clean}, risk={risk_score:.2f})")
            return incident_id
    finally:
        conn.close()


def get_incidents(
    limit: int = 100,
    offset: int = 0,
    db_path: Optional[Union[str, Path]] = None
) -> List[Dict[str, Any]]:
    """
    Retrieve incidents with decrypted sensitive fields and parsed violations JSON.
    Ordered chronologically with newest incidents first.
    """
    conn = get_connection(db_path)
    results: List[Dict[str, Any]] = []
    try:
        cursor = conn.execute(
            """
            SELECT id, timestamp, site, original_prompt, violations,
                   risk_score, action, justification, redacted_prompt
            FROM incidents
            ORDER BY id DESC
            LIMIT ? OFFSET ?;
            """,
            (limit, offset)
        )

        for row in cursor.fetchall():
            # Decrypt sensitive fields
            dec_prompt = decrypt_text(row["original_prompt"])
            dec_justification = decrypt_text(row["justification"]) if row["justification"] is not None else None

            # Parse violations JSON safely
            parsed_violations = []
            if row["violations"]:
                try:
                    parsed_violations = json.loads(row["violations"])
                except Exception:
                    parsed_violations = [{"raw": row["violations"]}]

            results.append({
                "id": row["id"],
                "timestamp": row["timestamp"],
                "site": row["site"],
                "original_prompt": dec_prompt,
                "violations": parsed_violations,
                "risk_score": float(row["risk_score"]),
                "action": row["action"],
                "justification": dec_justification,
                "redacted_prompt": row["redacted_prompt"],
            })
        return results
    finally:
        conn.close()


def get_stats(db_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """
    Compute aggregated statistics for the security dashboard.
    """
    conn = get_connection(db_path)
    try:
        # Total incident count
        cursor = conn.execute("SELECT COUNT(*) FROM incidents;")
        row = cursor.fetchone()
        total_incidents = row[0] if row else 0

        # Today's incident count (UTC)
        today_prefix = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        cursor = conn.execute("SELECT COUNT(*) FROM incidents WHERE timestamp LIKE ?;", (f"{today_prefix}%",))
        row = cursor.fetchone()
        today_incidents = row[0] if row else 0

        # Action distribution
        actions_map = {
            "BLOCKED": 0,
            "REDACTED": 0,
            "JUSTIFIED": 0,
            "CANCELLED": 0
        }
        cursor = conn.execute("SELECT action, COUNT(*) FROM incidents GROUP BY action;")
        for action, count in cursor.fetchall():
            if action:
                actions_map[action.upper()] = count

        # Violation type distribution
        violation_types: Dict[str, int] = {}
        cursor = conn.execute("SELECT violations FROM incidents WHERE violations IS NOT NULL AND violations != '';")
        for (violations_str,) in cursor.fetchall():
            try:
                v_list = json.loads(violations_str)
                if isinstance(v_list, list):
                    for v in v_list:
                        if isinstance(v, dict) and "type" in v:
                            v_type = str(v["type"]).upper()
                            violation_types[v_type] = violation_types.get(v_type, 0) + 1
            except Exception:
                continue

        return {
            "total_incidents": total_incidents,
            "today_incidents": today_incidents,
            "actions": actions_map,
            "violation_types": violation_types
        }
    finally:
        conn.close()
