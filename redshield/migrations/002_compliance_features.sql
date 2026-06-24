-- ============================================================
-- RedShield Compliance OS — Migration 002
-- Adds: RBAC role on users, reminder_sent + due_date on gaps,
--       file_path/size/mime on evidence, evidence_controls table
-- Run: sqlite3 data/redshield.db < migrations/002_compliance_features.sql
-- ============================================================

-- Role column on users (assessor | reviewer | approver | admin)
ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'assessor';

-- Gap SLA tracking
ALTER TABLE compliance_gaps ADD COLUMN due_date TEXT;
ALTER TABLE compliance_gaps ADD COLUMN reminder_sent INTEGER DEFAULT 0;

-- Evidence file storage columns (safe to run even if columns partly exist)
ALTER TABLE compliance_evidence ADD COLUMN file_path TEXT;
ALTER TABLE compliance_evidence ADD COLUMN file_size INTEGER;
ALTER TABLE compliance_evidence ADD COLUMN mime_type TEXT;

-- Evidence ↔ Controls many-to-many link table
CREATE TABLE IF NOT EXISTS evidence_controls (
    evidence_id  INTEGER NOT NULL,
    control_id   INTEGER NOT NULL,
    PRIMARY KEY (evidence_id, control_id),
    FOREIGN KEY (evidence_id) REFERENCES compliance_evidence(id) ON DELETE CASCADE,
    FOREIGN KEY (control_id)  REFERENCES framework_controls(id)  ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_evidence_controls_ev  ON evidence_controls(evidence_id);
CREATE INDEX IF NOT EXISTS idx_evidence_controls_ctrl ON evidence_controls(control_id);
