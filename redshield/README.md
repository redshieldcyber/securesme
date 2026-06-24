# RedShield Compliance OS

Multi-framework cybersecurity compliance platform built with Flask.
Supports CBN, ISO 27001:2022, extensible to NIST CSF, PCI DSS, NDPA, ISO 31000.

## Frameworks

| Framework | Controls | Status |
|---|---|---|
| CBN Cybersecurity Framework 2024 | 81 controls, 14 domains | ✓ Complete |
| ISO/IEC 27001:2022 | 118 controls (93 Annex A + 25 clauses) | ✓ Complete |
| NIST CSF, PCI DSS, NDPA, ISO 31000 | — | Seed pending |

Cross-framework mappings: 138 bidirectional (CBN ↔ ISO 27001)

## Quick Start

```bash
cp .env.example .env          # edit SECRET_KEY + ADMIN_PASS at minimum
python init_db.py             # creates ./data/redshield.db, seeds all frameworks
flask run --port 8000         # or: gunicorn "app:create_app()" -b 0.0.0.0:8000
celery -A tasks worker        # scan background tasks (requires Redis)
```

## Project Layout

```
app.py                  app factory
config.py               all env vars
init_db.py              schema + seed
tasks.py / scanner.py   Celery scan pipeline
validators.py           input validation
routes/                 auth, dashboard, billing, admin, compliance
engine/                 framework-agnostic compliance engine
frameworks/             CBN + ISO 27001 seed data + mappings
migrations/             SQL schema + runner
templates/              31 Jinja2 templates
```

## ISO 27001 Compliance OS

- Full Clauses 4-10 (mandatory, cannot be excluded)
- All 93 Annex A controls (A.5-A.8) with evidence guidance
- Statement of Applicability generator (Clause 6.1.3 compliant)
- 71 critical controls flagged for certification readiness
- Auto-gap creation on non-compliant responses
- Cross-framework credit: one compliant control satisfies both CBN and ISO where mapped

## Next Steps

- NIST CSF 2.0, PCI DSS 4.0, NDPA 2023 seeds
- Evidence file uploads (schema ready)
- Roadmap task UI (schema ready)
- SQLite → PostgreSQL (required before multi-user production)
