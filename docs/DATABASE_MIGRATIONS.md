# TraceSutra Database Migrations (Alembic)

TraceSutra uses **Alembic** (`backend/alembic/`) configured with SQLAlchemy 2.0 metadata from all 17 ORM models (`app.models`) and `render_as_batch=True` for SQLite compatibility.

## Configuration

- Config file: `backend/alembic.ini`
- Environment script: `backend/alembic/env.py`
- Migration scripts: `backend/alembic/versions/`
- Database URL resolution: reads `DATABASE_URL` environment variable or `app.config.get_settings().database_url`.

## Common Commands (run from `backend/`)

### 1. Fresh Database Setup
```powershell
.\.venv\Scripts\alembic.exe upgrade head
```

### 2. Existing Pre-Alembic SQLite Database (`tracesutra.db`)
If your database was created prior to Alembic (all 17 tables already exist without `alembic_version`), **stamp** the existing database without dropping or altering tables:
```powershell
.\.venv\Scripts\alembic.exe stamp head
.\.venv\Scripts\alembic.exe check
```

### 3. Inspect Current Revision & Schema Parity
```powershell
.\.venv\Scripts\alembic.exe current
.\.venv\Scripts\alembic.exe history --verbose
.\.venv\Scripts\alembic.exe check
```

### 4. Generate a New Migration After Model Changes
```powershell
.\.venv\Scripts\alembic.exe revision --autogenerate -m "describe_change"
```

### 5. Roll Back One Revision (or to Base on Empty/Test DB)
```powershell
.\.venv\Scripts\alembic.exe downgrade -1
```
*(Never run `downgrade base` on a production database with live investigation records.)*
