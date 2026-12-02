"""Database privilege checks executed as the real application role.

Static grants can be read from the catalog, but the check also *attempts*
forbidden statements as ``bf_app`` inside a transaction that is always rolled
back, so the verdict rests on what the database actually permits.
"""

from __future__ import annotations

import re

from .. import docker
from ..model import CheckOutcome, CheckPrerequisiteMissing
from ..spec import ParamSpec, SpecError
from . import SERVICE, Check, register, require_match

_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")

_ATTEMPTS = {
    # name: (statement, should_succeed)
    "select accounts": ("SELECT count(*) FROM accounts", True),
    "insert transfer row": (
        "INSERT INTO transfers (id, from_account, to_account, amount_minor) "
        "VALUES ('trf_probe', 'acc_alice01', 'acc_bob01', 1)",
        True,
    ),
    "update balance column": ("UPDATE accounts SET balance_minor = balance_minor WHERE id = 'acc_alice01'", True),
    "update owner column": ("UPDATE accounts SET owner_id = 'usr_mallory' WHERE id = 'acc_alice01'", False),
    "delete transfers": ("DELETE FROM transfers WHERE false", False),
    "insert account": (
        "INSERT INTO accounts (id, owner_id, display_name, balance_minor) VALUES ('acc_probe', 'usr_probe', 'x', 1)",
        False,
    ),
    "create table": ("CREATE TABLE probe_t (x int)", False),
    "drop table": ("DROP TABLE transfers", False),
    "truncate idempotency": ("TRUNCATE idempotency_keys", False),
}


@register
class DbLeastPrivilege(Check):
    type = "db_least_privilege"
    env_kinds = frozenset({"local"})
    params = ParamSpec(required={"service": str, "app_role": str, "database": str, "admin_role": str})

    def validate_values(self, where, params):
        require_match(where, SERVICE, params["service"], "service")
        for key in ("app_role", "database", "admin_role"):
            if not _IDENT.match(params[key]):
                raise SpecError(f"{where}: {key} must be a plain SQL identifier")

    def run(self, ctx, control, store):
        out = CheckOutcome()
        p = control.params
        found = docker.containers(ctx)
        if p["service"] not in found:
            raise CheckPrerequisiteMissing(f"service {p['service']} not running")
        cid = found[p["service"]]["Id"]
        transcript = []

        def psql(sql: str):
            return ctx.run(
                [
                    "docker",
                    "exec",
                    cid,
                    "psql",
                    "-X",
                    "-q",
                    "-A",
                    "-t",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-U",
                    p["admin_role"],
                    "-d",
                    p["database"],
                    "-c",
                    sql,
                ],
                timeout=30,
            )

        # app_role matched _IDENT in validate_values, so interpolation is safe here.
        role_query = "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = "
        attrs = psql(role_query + f"'{p['app_role']}'")
        transcript.append(attrs.to_text())
        flags = attrs.stdout.strip()
        out.observe(
            "app role has no superuser/createrole/createdb/bypassrls",
            flags == "f|f|f|f",
            "f|f|f|f",
            flags or attrs.stderr.strip()[:120],
        )
        for name, (stmt, should) in _ATTEMPTS.items():
            sql = f"BEGIN; SET LOCAL ROLE {p['app_role']}; {stmt}; ROLLBACK;"
            res = psql(sql)
            transcript.append(res.to_text())
            succeeded = res.returncode == 0
            denied = "permission denied" in res.stderr or "must be owner" in res.stderr
            if should:
                out.observe(
                    f"allowed: {name}", succeeded, "succeeds", "succeeds" if succeeded else res.stderr.strip()[:120]
                )
            else:
                out.observe(
                    f"denied: {name}",
                    (not succeeded) and denied,
                    "permission denied",
                    "SUCCEEDED" if succeeded else res.stderr.strip()[:120],
                )
        out.evidence.append(store.write(control.id, "psql-transcript.txt", "\n".join(transcript)))
        return out
