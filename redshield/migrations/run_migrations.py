"""
RedShield Compliance OS — Migration Runner
Applies schema migration and seeds framework data.

Usage:
    python migrations/run_migrations.py
    python migrations/run_migrations.py /path/to/custom.db
"""

import os
import sys
import sqlite3

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))

SCHEMA_FILE = os.path.join(os.path.dirname(__file__), '001_framework_schema.sql')


def run():
    db_path = sys.argv[1] if len(sys.argv) > 1 else DB_PATH

    if not os.path.exists(db_path):
        print(f'[ERROR] Database not found at {db_path}')
        print('        Run init_db.py first to create the core tables.')
        sys.exit(1)

    print(f'[INFO] Applying migration to: {db_path}')
    conn = sqlite3.connect(db_path)

    # ── Apply schema ──────────────────────────────────────────────────────
    with open(SCHEMA_FILE, 'r') as f:
        schema_sql = f.read()

    conn.executescript(schema_sql)
    conn.commit()
    print('[OK] Schema migration applied.')

    # ── Check if old CBN-only tables exist and migrate data ───────────────
    old_tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='cbn_sections'"
    ).fetchone()

    if old_tables:
        existing_fw = conn.execute(
            "SELECT COUNT(*) FROM frameworks WHERE code='CBN'"
        ).fetchone()[0]

        if existing_fw == 0:
            print('[INFO] Old cbn_sections found — migrating CBN data to new schema...')
            _migrate_cbn_data(conn)
        else:
            print('[INFO] CBN framework already in new schema — skipping CBN migration.')

    conn.close()

    # ── Seed frameworks ───────────────────────────────────────────────────
    print('[INFO] Running framework seed...')
    # Add parent dir to path so we can import the seed script
    parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, parent)
    from frameworks.seed_frameworks import seed
    seed(db_path)

    print('\n[DONE] Migration complete. Summary:')
    conn2 = sqlite3.connect(db_path)
    for table in ['frameworks', 'framework_domains', 'framework_controls', 'control_mappings']:
        count = conn2.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        print(f'       {table}: {count} rows')
    conn2.close()


def _migrate_cbn_data(conn):
    """
    Migrate existing assessment data from old CBN-only schema to new universal schema.
    Maps: cbn_requirements.id → framework_controls.id via ref_code match.
    Assessment responses use control_id (was requirement_id).
    """
    # This is a data migration — only needed if the org has existing CBN assessment data.
    # The new seed will re-insert CBN controls with new IDs in framework_controls.
    # After seeding, we need to update assessment_responses to use new control IDs.
    # For new deployments this function is a no-op.

    old_reqs = conn.execute("SELECT id, ref_code FROM cbn_requirements").fetchall()
    if not old_reqs:
        print('[INFO] No old CBN requirements to migrate.')
        return

    print(f'[INFO] Found {len(old_reqs)} old CBN requirements to map.')

    # We'll run the seed first (called after this function), then update responses.
    # Store mapping in a temp table for post-seed update.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS _migration_req_map (
            old_req_id INTEGER,
            ref_code   TEXT
        )
    """)
    for req in old_reqs:
        conn.execute(
            "INSERT INTO _migration_req_map VALUES (?,?)", (req[0], req[1])
        )
    conn.commit()
    print('[OK] CBN requirement ref_codes stored for post-seed mapping.')


def post_seed_migrate_responses(db_path: str = DB_PATH):
    """
    Call after seed_frameworks.py has run to fix assessment_response control_ids.
    This maps old requirement_id (cbn_requirements.id) → new control_id (framework_controls.id).
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    # Check if migration map exists
    has_map = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='_migration_req_map'"
    ).fetchone()
    if not has_map:
        print('[INFO] No migration map found — nothing to migrate.')
        conn.close()
        return

    # Get CBN framework id
    cbn_fw = conn.execute("SELECT id FROM frameworks WHERE code='CBN'").fetchone()
    if not cbn_fw:
        print('[ERROR] CBN framework not found in new schema. Run seed first.')
        conn.close()
        return

    cbn_fw_id = cbn_fw['id']
    old_reqs = conn.execute("SELECT old_req_id, ref_code FROM _migration_req_map").fetchall()

    migrated = 0
    for old_req in old_reqs:
        new_ctrl = conn.execute(
            "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
            (cbn_fw_id, old_req['ref_code'])
        ).fetchone()
        if new_ctrl:
            # Update assessment_responses: set control_id where old requirement_id was used
            conn.execute(
                """UPDATE assessment_responses
                   SET control_id=?
                   WHERE requirement_id=?""",
                (new_ctrl['id'], old_req['old_req_id'])
            )
            migrated += 1

    conn.commit()

    # Update gaps table similarly
    for old_req in old_reqs:
        new_ctrl = conn.execute(
            "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
            (cbn_fw_id, old_req['ref_code'])
        ).fetchone()
        if new_ctrl:
            conn.execute(
                "UPDATE compliance_gaps SET control_id=? WHERE requirement_id=?",
                (new_ctrl['id'], old_req['old_req_id'])
            )

    conn.commit()

    # Update assessments table to have framework_id
    conn.execute(
        "UPDATE assessments SET framework_id=? WHERE framework_id IS NULL OR framework_id=0",
        (cbn_fw_id,)
    )
    conn.commit()

    # Drop temp table
    conn.execute("DROP TABLE IF EXISTS _migration_req_map")
    conn.commit()
    conn.close()

    print(f'[OK] Migrated {migrated} assessment responses to new control IDs.')


if __name__ == '__main__':
    run()
    # After seeding, fix existing data if any
    db = sys.argv[1] if len(sys.argv) > 1 else DB_PATH
    post_seed_migrate_responses(db)
