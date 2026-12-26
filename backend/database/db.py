"""
Kali AI - Database Layer
SQLite storage for assessments, using aiosqlite for async access.
"""

from __future__ import annotations

import json
import aiosqlite
from backend.core.config import get_settings
from backend.models.schemas import Assessment


_DB_PATH: str | None = None


def set_db_path(path: str | None) -> None:
    """Override database file path (e.g. for testing)."""
    global _DB_PATH
    _DB_PATH = path


def _get_db_path() -> str:
    global _DB_PATH
    if _DB_PATH is None:
        _DB_PATH = get_settings().DATABASE_PATH
    return _DB_PATH


async def init_db() -> None:
    """Create the assessments and target_assets tables if they do not exist."""
    path = _get_db_path()
    async with aiosqlite.connect(path) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS assessments (
                id TEXT PRIMARY KEY,
                objective TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                plan_json TEXT,
                steps_json TEXT DEFAULT '[]',
                findings_json TEXT DEFAULT '[]',
                report TEXT,
                demo_mode INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS target_assets (
                target TEXT NOT NULL,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                source_tool TEXT DEFAULT '',
                metadata_json TEXT DEFAULT '{}',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                PRIMARY KEY (target, kind, value)
            )
        """)
        await db.commit()


async def save_assessment(assessment: Assessment) -> None:
    """Insert a new assessment, ensuring tables exist."""
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        await db.execute(
            """INSERT INTO assessments
               (id, objective, status, plan_json, steps_json, findings_json, report, demo_mode, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                assessment.id,
                assessment.objective,
                assessment.status.value,
                assessment.plan.model_dump_json() if assessment.plan else None,
                json.dumps([s.model_dump(mode="json") for s in assessment.steps]),
                json.dumps([f.model_dump(mode="json") for f in assessment.findings]),
                assessment.report,
                1 if assessment.demo_mode else 0,
                assessment.created_at.isoformat(),
                assessment.updated_at.isoformat(),
            ),
        )
        await db.commit()


async def update_assessment(assessment: Assessment) -> None:
    """Update an existing assessment."""
    async with aiosqlite.connect(_get_db_path()) as db:
        await db.execute(
            """UPDATE assessments
               SET objective=?, status=?, plan_json=?, steps_json=?, findings_json=?,
                   report=?, demo_mode=?, updated_at=?
               WHERE id=?""",
            (
                assessment.objective,
                assessment.status.value,
                assessment.plan.model_dump_json() if assessment.plan else None,
                json.dumps([s.model_dump(mode="json") for s in assessment.steps]),
                json.dumps([f.model_dump(mode="json") for f in assessment.findings]),
                assessment.report,
                1 if assessment.demo_mode else 0,
                assessment.updated_at.isoformat(),
                assessment.id,
            ),
        )
        await db.commit()


def _row_to_assessment(row: dict) -> Assessment:
    """Convert a sqlite row dict to an Assessment model."""
    from backend.models.schemas import AssessmentPlan, AgentStep, Finding, AssessmentStatus

    plan = None
    if row["plan_json"]:
        plan = AssessmentPlan.model_validate_json(row["plan_json"])

    steps_raw = json.loads(row["steps_json"]) if row["steps_json"] else []
    steps = [AgentStep.model_validate(s) for s in steps_raw]

    findings_raw = json.loads(row["findings_json"]) if row["findings_json"] else []
    findings = [Finding.model_validate(f) for f in findings_raw]

    return Assessment(
        id=row["id"],
        objective=row["objective"],
        status=AssessmentStatus(row["status"]),
        plan=plan,
        steps=steps,
        findings=findings,
        report=row["report"],
        demo_mode=bool(row["demo_mode"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


async def get_assessment(assessment_id: str) -> Assessment | None:
    """Retrieve a single assessment by ID."""
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)) as cursor:
            row = await cursor.fetchone()
            if row is None:
                return None
            return _row_to_assessment(dict(row))


async def list_assessments(limit: int = 50) -> list[Assessment]:
    """List recent assessments, newest first."""
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM assessments ORDER BY created_at DESC LIMIT ?", (limit,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [_row_to_assessment(dict(r)) for r in rows]


async def find_assessment(id_or_prefix: str) -> Assessment | None:
    """Lookup an assessment by full ID or unique leading prefix."""
    key = (id_or_prefix or "").strip()
    if not key:
        return None
    exact = await get_assessment(key)
    if exact is not None:
        return exact
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM assessments WHERE id LIKE ? ORDER BY created_at DESC LIMIT 2",
            (f"{key}%",),
        ) as cursor:
            rows = await cursor.fetchall()
            if len(rows) == 1:
                return _row_to_assessment(dict(rows[0]))
            return None


async def delete_assessment(assessment_id: str) -> bool:
    """Delete an assessment by ID. Returns True if a row was removed."""
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        cursor = await db.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
        await db.commit()
        return (cursor.rowcount or 0) > 0


# ── Persistent Target Asset Graph ────────────────────────────────────────────

async def record_assets(
    target: str,
    assets: list[dict],
) -> int:
    """Upsert discovered assets (ports, tech, endpoints, WAF, CVEs) for *target*."""
    from datetime import datetime, timezone

    host = (target or "").strip().lower()
    if not host or not assets:
        return 0
    await init_db()
    now = datetime.now(timezone.utc).isoformat()
    count = 0
    async with aiosqlite.connect(_get_db_path()) as db:
        for item in assets:
            kind = str(item.get("kind") or "").strip().lower()
            value = str(item.get("value") or "").strip()
            if not kind or not value:
                continue
            source = str(item.get("source_tool") or "").strip()
            meta = json.dumps(item.get("metadata") or {}, default=str)
            await db.execute(
                """INSERT INTO target_assets (target, kind, value, source_tool, metadata_json, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(target, kind, value) DO UPDATE SET
                       last_seen = excluded.last_seen,
                       source_tool = CASE WHEN excluded.source_tool != '' THEN excluded.source_tool ELSE target_assets.source_tool END,
                       metadata_json = excluded.metadata_json""",
                (host, kind, value, source, meta, now, now),
            )
            count += 1
        await db.commit()
    return count


async def get_target_assets(target: str, kind: str = "") -> list[dict]:
    """Return persisted assets for *target* (optionally filtered by *kind*)."""
    host = (target or "").strip().lower()
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        db.row_factory = aiosqlite.Row
        if kind:
            sql = "SELECT * FROM target_assets WHERE target = ? AND kind = ? ORDER BY kind, value"
            params: tuple = (host, kind.strip().lower())
        else:
            sql = "SELECT * FROM target_assets WHERE target = ? ORDER BY kind, value"
            params = (host,)
        async with db.execute(sql, params) as cursor:
            rows = await cursor.fetchall()
            out: list[dict] = []
            for r in rows:
                d = dict(r)
                try:
                    d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
                except Exception:
                    d["metadata"] = {}
                out.append(d)
            return out


async def list_known_targets(limit: int = 50) -> list[dict]:
    """List targets stored in the asset graph with asset counts."""
    await init_db()
    async with aiosqlite.connect(_get_db_path()) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            """SELECT target, COUNT(*) AS asset_count, MAX(last_seen) AS last_seen
               FROM target_assets GROUP BY target ORDER BY last_seen DESC LIMIT ?""",
            (limit,),
        ) as cursor:
            return [dict(r) for r in await cursor.fetchall()]
