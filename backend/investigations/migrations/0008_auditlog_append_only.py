"""
Database-level append-only enforcement for the audit log (schema §8).

This is a REAL Postgres/SQLite constraint, not ORM discipline: a BEFORE
UPDATE/DELETE trigger raises an exception, so even a direct SQL shell (or a
Django .update()/.delete() that bypasses model methods) cannot mutate history.
On Postgres we additionally REVOKE UPDATE/DELETE from PUBLIC; the trigger is the
belt-and-suspenders that also binds the table owner.

Production note: the app should ideally connect as a NON-owner role with only
INSERT/SELECT on this table. The trigger guarantees immutability regardless.
"""

from django.db import migrations

TABLE = "investigations_auditlog"

# One statement per list element — SQLite executes only a single statement per
# call, so never concatenate.
POSTGRES_UP = [
    # No '%' in the RAISE message: psycopg treats '%' as a query placeholder,
    # and TG_OP interpolation isn't worth the escaping fragility here.
    """
    CREATE OR REPLACE FUNCTION auditlog_append_only() RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'investigations_auditlog is append-only (UPDATE/DELETE forbidden)';
    END;
    $$ LANGUAGE plpgsql;
    """,
    f"DROP TRIGGER IF EXISTS auditlog_no_mutate ON {TABLE};",
    f"CREATE TRIGGER auditlog_no_mutate BEFORE UPDATE OR DELETE ON {TABLE} "
    f"FOR EACH ROW EXECUTE FUNCTION auditlog_append_only();",
    f"REVOKE UPDATE, DELETE ON {TABLE} FROM PUBLIC;",
]
POSTGRES_DOWN = [
    f"DROP TRIGGER IF EXISTS auditlog_no_mutate ON {TABLE};",
    "DROP FUNCTION IF EXISTS auditlog_append_only();",
]
SQLITE_UP = [
    f"CREATE TRIGGER auditlog_no_update BEFORE UPDATE ON {TABLE} "
    f"BEGIN SELECT RAISE(ABORT, 'investigations_auditlog is append-only'); END;",
    f"CREATE TRIGGER auditlog_no_delete BEFORE DELETE ON {TABLE} "
    f"BEGIN SELECT RAISE(ABORT, 'investigations_auditlog is append-only'); END;",
]
SQLITE_DOWN = [
    "DROP TRIGGER IF EXISTS auditlog_no_update;",
    "DROP TRIGGER IF EXISTS auditlog_no_delete;",
]


def _run(schema_editor, pg, sqlite):
    vendor = schema_editor.connection.vendor
    stmts = pg if vendor == "postgresql" else sqlite if vendor == "sqlite" else []
    for stmt in stmts:
        schema_editor.execute(stmt)


def apply_trigger(apps, schema_editor):
    _run(schema_editor, POSTGRES_UP, SQLITE_UP)


def remove_trigger(apps, schema_editor):
    _run(schema_editor, POSTGRES_DOWN, SQLITE_DOWN)


class Migration(migrations.Migration):
    dependencies = [("investigations", "0007_auditlog_investigation_domain_and_more")]
    operations = [migrations.RunPython(apply_trigger, remove_trigger)]
