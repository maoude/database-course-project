"""Automatic checker for the database project (PostgreSQL 18 with pgvector, any topic).

Usage: python checker/check.py [repo_folder] [--json result.json]
Needs a disposable PostgreSQL server (see README) and: pip install "psycopg[binary]"
The postgres password is read from the CHECK_DB_PASSWORD environment variable.
"""
import argparse, csv, json, math, os, re, secrets, sys, threading, time
from pathlib import Path

import psycopg
from psycopg import sql as q

MODULE_FILES = ["1_tables.sql", "2_nosql_ai.sql", "3_code.sql", "4_security.sql", "5_data.sql"]
SHARED_FILES = ["2_links.sql", "3_process.sql"]
KINDS = ("ACCEPT", "REJECT", "CONSTRAINT", "TRIGGER", "FUNCTION", "DENIED", "ALLOWED", "CONCURRENT")
TABLE_RIGHTS = ("SELECT", "INSERT", "UPDATE", "DELETE")
FORBIDDEN = [
    (r"^\s*\\", "psql commands that start with a backslash"),
    (r"\b(CREATE|ALTER|DROP)\s+DATABASE\b", "CREATE/ALTER/DROP DATABASE"),
    (r"\bALTER\s+SYSTEM\b", "ALTER SYSTEM"),
    (r"\bPASSWORD\s+'", "a password written in the file"),
    (r"\bPROGRAM\s+'|\bpg_read_\w+|\blo_import\b|\bdblink\w*", "access to files, programs or other servers"),
]
MAX_BYTES = 2_000_000


# ---------- reading files ----------
def strip_comments(text):
    return re.sub(r"--[^\n]*", " ", re.sub(r"/\*.*?\*/", " ", text, flags=re.S))


def read_sql(path):
    if not path.is_file():
        raise ValueError(f"{path.parent.name}/{path.name} is missing")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path.name} is larger than 2 MB")
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")
    text = text.replace("\r\n", "\n")
    for pattern, label in FORBIDDEN:
        if re.search(pattern, strip_comments(text), re.I | re.M):
            raise ValueError(f"{path.parent.name}/{path.name} contains {label}")
    return text


def parse_tests(text):
    tests, current = [], None
    for line in text.split("\n"):
        m = re.match(r"\s*--\s*TEST\s+(\w+)\s*(\w+)?\s*:\s*(.*)$", line, re.I)
        if m:
            kind = m[1].upper()
            if kind not in KINDS:
                raise ValueError(f"unknown test type {kind}; use one of {', '.join(KINDS)}")
            if (kind in ("DENIED", "ALLOWED")) != bool(m[2]):
                raise ValueError(f"test '{m[3]}': DENIED and ALLOWED need a role name, the other types do not")
            current = dict(kind=kind, role=m[2], title=m[3].strip(), body="")
            tests.append(current)
        elif current is not None:
            current["body"] += line + "\n"
    return tests


def load_tests(path):
    try:
        return parse_tests(read_sql(path)), ""
    except ValueError as exc:
        return [], str(exc)


def load_project(repo):
    p = json.loads((Path(repo) / "project.json").read_text(encoding="utf-8-sig"))
    members = p.get("members", [])
    if len(members) != 3:
        raise ValueError("project.json must list exactly 3 members")
    for i, m in enumerate(members, 1):
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,30}", m.get("schema", "")):
            raise ValueError(f"member {i}: schema must be a simple lower-case name such as booking")
        m["folder"] = f"module{i}"
    names = [m["schema"] for m in members]
    if len(set(names)) != 3 or set(names) & {"public", "shared", "information_schema"} or any(n.startswith("pg_") for n in names):
        raise ValueError("the three schema names must be different, and not public, shared or pg_...")
    return p


# ---------- PostgreSQL ----------
class Server:
    def __init__(self, host, port, password):
        self.base = dict(host=host, port=port, connect_timeout=5)
        self.password = password

    def connect(self, db="postgres", user="postgres", password=None, autocommit=True):
        return psycopg.connect(dbname=db, user=user, password=password or self.password, autocommit=autocommit,
                               options="-c statement_timeout=20000 -c lock_timeout=15000", **self.base)

    def wait(self, seconds=90):
        end = time.time() + seconds
        while True:
            try:
                with self.connect() as c:
                    if c.info.server_version < 160000:
                        raise SystemExit("PostgreSQL 16 or newer is needed (the course uses 18)")
                return
            except psycopg.OperationalError as exc:
                if time.time() > end:
                    raise SystemExit(f"Cannot reach PostgreSQL: {exc}")
                time.sleep(2)


def run(conn, text, params=None):
    """Run one or more statements; return the rows of the last result."""
    rows = []
    with conn.cursor() as cur:
        cur.execute(text, params)
        while True:
            rows = cur.fetchall() if cur.description else rows
            if not cur.nextset():
                return rows


def message(exc):
    return " ".join(str(getattr(getattr(exc, "diag", None), "message_primary", None) or exc).split())[:250]


class TempDb:
    """A new database with its own ordinary owner. The database and every new role are removed at the end."""
    def __init__(self, server):
        self.server, self.name, self.password = server, "proj_" + secrets.token_hex(5), secrets.token_hex(12)

    def __enter__(self):
        with self.server.connect() as admin:
            self.before = {r[0] for r in run(admin, "SELECT rolname FROM pg_roles")}
            run(admin, f"CREATE ROLE {self.name} LOGIN CREATEROLE PASSWORD '{self.password}'")
            run(admin, f"ALTER ROLE {self.name} SET createrole_self_grant = 'set'")
            run(admin, f"CREATE DATABASE {self.name} OWNER {self.name}")
        self.admin = self.server.connect(self.name)
        run(self.admin, f"CREATE EXTENSION vector; CREATE SCHEMA shared AUTHORIZATION {self.name}")
        return self

    def owner(self, autocommit=True):
        return self.server.connect(self.name, self.name, self.password, autocommit)

    def query(self, text, params=None):
        return run(self.admin, text, params)

    def one(self, text, params=None):
        return self.query(text, params)[0][0]

    def build(self, path):
        """Run a whole file as one transaction. Return a list with its error, or an empty list."""
        try:
            text = read_sql(path)
        except ValueError as exc:
            return [str(exc)]
        with self.owner() as conn:
            try:
                run(conn, text)
                return []
            except psycopg.Error as exc:
                spot = exc.diag.statement_position
                line = f", line {text[:int(spot)].count(chr(10)) + 1}" if spot else ""
                return [f"{path.parent.name}/{path.name}{line}: {message(exc)}"]

    def roles(self):
        return [r[0] for r in self.query("SELECT rolname FROM pg_roles ORDER BY 1") if r[0] not in self.before and r[0] != self.name]

    def __exit__(self, *_):
        roles = self.roles()
        self.admin.close()
        with self.server.connect() as admin:
            run(admin, f"DROP DATABASE {self.name} WITH (FORCE)")
            for r in roles + [self.name]:
                try:
                    run(admin, q.SQL("DROP OWNED BY {0} CASCADE; DROP ROLE {0}").format(q.Identifier(r)))
                except psycopg.Error as exc:
                    print("Cleanup warning:", message(exc))


# ---------- the students' tests: each one runs alone and is undone ----------
def run_test(db, test, triggers_off=()):
    if not strip_comments(test["body"]).strip():
        return False, "the test is empty"
    kind = test["kind"]
    conn = db.owner(autocommit=False)
    try:
        for table in triggers_off:
            run(conn, f"ALTER TABLE {table} DISABLE TRIGGER USER")
        if test["role"]:
            run(conn, q.SQL("SET LOCAL ROLE {}").format(q.Identifier(test["role"])))
        try:
            rows, code, text = run(conn, test["body"]), None, ""
        except psycopg.Error as exc:
            rows, code, text = [], exc.sqlstate or "?", message(exc)
    except psycopg.Error as exc:
        return False, message(exc)
    finally:
        conn.rollback()
        conn.close()
    if kind in ("REJECT", "CONSTRAINT", "DENIED"):
        if code is None:
            return False, "no error was raised"
        good = {"REJECT": code == "P0001", "CONSTRAINT": code.startswith("23"), "DENIED": code == "42501"}[kind]
        wanted = {"REJECT": "an error from RAISE EXCEPTION", "CONSTRAINT": "a constraint error", "DENIED": "permission denied"}[kind]
        return good, "" if good else f"expected {wanted}, got {code}: {text}"
    if code:
        return False, f"unexpected error {code}: {text}"
    ok = bool(rows) and rows[-1][0] in (True, 1)
    return ok, "" if ok else "the last SELECT did not return true"


def run_concurrent(db, test):
    """Two sessions want the same thing; the second starts before the first commits. Only one may succeed."""
    parts = re.split(r"^\s*--\s*AND\s*$", test["body"], flags=re.I | re.M)
    if len(parts) != 2 or not all(strip_comments(p).strip() for p in parts):
        return False, "write the call of the first user, a line '-- AND', then the call of the second user"
    first, result = db.owner(autocommit=False), {}
    second = db.owner(autocommit=False)
    def go():
        try:
            run(second, parts[1])
            second.commit()
            result["second"] = None
        except psycopg.Error as exc:
            result["second"] = f"{exc.sqlstate}: {message(exc)}"
    try:
        run(first, parts[0])
        t = threading.Thread(target=go)
        t.start()
        time.sleep(1)
        first.commit()
        t.join(25)
    except psycopg.Error as exc:
        return False, f"the first session failed: {message(exc)}"
    finally:
        first.close()
        second.close()
    if result.get("second") is None:
        return False, "both sessions succeeded, so the same thing was given twice"
    ok = result["second"][:5] in ("P0001", "40001") or result["second"].startswith("23")
    return ok, "" if ok else f"the second session failed for another reason: {result['second']}"


def tests_result(db, tests, kind, minimum, names=(), **options):
    chosen = [t for t in tests if t["kind"] == kind]
    problems = [] if len(chosen) >= minimum else [f"{len(chosen)} {kind} tests found, {minimum} needed"]
    for t in chosen:
        ok, why = run_concurrent(db, t) if kind == "CONCURRENT" else run_test(db, t, **options)
        if not ok:
            problems.append(f"'{t['title']}': {why}")
    text = strip_comments("\n".join(t["body"] for t in chosen)).lower()
    missing = [n for n in names if not re.search(rf"\b{re.escape(n.lower())}\b", text)]
    if missing:
        problems.append("no test calls " + ", ".join(missing))
    return not problems, "; ".join(problems)


class Marks:
    def __init__(self):
        self.items = []

    def add(self, points, title, ok, reason=""):
        self.items.append(dict(title=title, points=points, ok=bool(ok), reason="" if ok else str(reason)[:900]))

    def pack(self):
        return dict(score=sum(i["points"] for i in self.items if i["ok"]), total=sum(i["points"] for i in self.items), items=self.items)


# ---------- access rights ----------
def rights(db, schema, roles):
    """What each role can really do: {(object, role): {"SELECT", "UPDATE(phone)", "EXECUTE"}}"""
    found = {}
    relations = [r[0] for r in db.query("SELECT relname FROM pg_class WHERE relnamespace = %s::regnamespace AND relkind IN ('r','p','v','m')", [schema])]
    routines = db.query("SELECT proname, oid FROM pg_proc WHERE pronamespace = %s::regnamespace AND prorettype <> 'trigger'::regtype", [schema])
    for role in roles:
        usage = db.one("SELECT has_schema_privilege(%s, %s, 'USAGE')", [role, schema])
        for rel in relations:
            name, got = f"{schema}.{rel}", set()
            for p in TABLE_RIGHTS + ("TRUNCATE",):
                if db.one("SELECT has_table_privilege(%s, %s, %s)", [role, name, p]):
                    got.add(p)
                elif p in ("SELECT", "INSERT", "UPDATE"):
                    cols = [r[0] for r in db.query("SELECT attname FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped "
                                                   "AND has_column_privilege(%s, attrelid, attnum, %s)", [name, role, p])]
                    if cols:
                        got.add(f"{p}({'|'.join(sorted(cols))})")
            if got and usage:
                found[rel, role] = got
        for proname, oid in routines:
            if usage and db.one("SELECT has_function_privilege(%s, %s::oid, 'EXECUTE')", [role, oid]):
                found[proname, role] = {"EXECUTE"}
    return found


def read_matrix(path):
    if not path.is_file():
        raise ValueError("access_matrix.csv is missing")
    wanted = {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            if not row.get("object") or row["object"].startswith("#"):
                continue
            got = set()
            for p in (row.get("privileges") or "").split():
                m = re.fullmatch(r"(\w+)\(([\w|]+)\)", p)
                got.add(f"{m[1].upper()}({'|'.join(sorted(m[2].split('|')))})" if m else p.upper())
            if got:
                wanted[row["object"].strip(), row["role"].strip()] = got
    return wanted


def compare(wanted, real):
    show = lambda s: " ".join(sorted(s)) or "nothing"
    return [f"{o} for {r}: matrix says {show(wanted.get((o, r), set()))}, database gives {show(real.get((o, r), set()))}"
            for o, r in sorted(set(wanted) | set(real)) if wanted.get((o, r), set()) != real.get((o, r), set())]


def cosine(a, b):
    return sum(x * y for x, y in zip(a, b)) / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(x * x for x in b)))


def check_similar(db, schema):
    """Compare find_similar with a calculation made here. Return a problem text or ''."""
    data = db.query(f"SELECT item_id, model_id, embedding::text FROM {schema}.embedding")
    models = {}
    for item, model, vec in data:
        models.setdefault(model, {})[item] = json.loads(vec)
    model, vectors = max(models.items(), key=lambda x: len(x[1]))
    if len(vectors) < 10:
        return "fewer than 10 items with the same model_id"
    for item in sorted(vectors)[:3]:
        rows = db.query(f"SELECT item_id, similarity FROM {schema}.find_similar(%s, %s, 3)", [item, model])
        best = sorted((cosine(vectors[item], v) for k, v in vectors.items() if k != item), reverse=True)[:3]
        if len(rows) != 3 or item in {r[0] for r in rows}:
            return f"item {item}: expected 3 other items"
        for (other, got), right in zip(rows, best):
            if other not in vectors or abs(float(got) - right) > 0.001 or abs(cosine(vectors[item], vectors[other]) - float(got)) > 0.001:
                return f"item {item}: got {[round(float(r[1]), 3) for r in rows]}, expected {[round(b, 3) for b in best]}"
    return ""


# ---------- one student's module, alone in its own database ----------
def build_module(db, folder):
    return [e for name in MODULE_FILES for e in db.build(folder / name)]


def check_module(server, repo, member):
    m, repo, s = Marks(), Path(repo), member["schema"]
    folder = repo / member["folder"]
    with TempDb(server) as db:
        role_errors = db.build(repo / "shared" / "1_roles.sql")
        errors = build_module(db, folder)
        exists = db.one("SELECT to_regnamespace(%s) IS NOT NULL", [s])
        if not exists:
            m.add(50, "Module builds alone without errors", False, "; ".join((role_errors + errors)[:5]) or f"schema {s} was not created")
            return m
        rel = lambda kinds: [r[0] for r in db.query(f"SELECT relname FROM pg_class WHERE relnamespace = %s::regnamespace AND relkind IN ({kinds}) ORDER BY 1", [s])]
        tables, views = rel("'r','p'"), rel("'v','m'")
        code = db.query("SELECT proname, prokind::text, prorettype = 'trigger'::regtype FROM pg_proc WHERE pronamespace = %s::regnamespace", [s])
        procs = sorted({n for n, k, t in code if k == "p"})
        funcs = sorted({n for n, k, t in code if k == "f" and not t and n != "find_similar"})
        triggers = [r[0] for r in db.query("SELECT DISTINCT tgrelid::regclass::text FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                                           "WHERE c.relnamespace = %s::regnamespace AND NOT tgisinternal AND tgenabled <> 'D'", [s])]
        con = lambda kind: db.one("SELECT count(*) FROM pg_constraint WHERE connamespace = %s::regnamespace AND conrelid <> 0 AND contype = %s", [s, kind])
        index = [r[0] for r in db.query("SELECT pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid "
                                        "WHERE c.relnamespace = %s::regnamespace AND NOT i.indisprimary "
                                        "AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid)", [s])]
        roles = db.roles()

        # standard SQL
        m.add(4, "Module builds alone without errors", tables and not errors, "; ".join(errors[:5]) or "no tables")
        core = [t for t in tables if t != "embedding"]
        keyed = {r[0] for r in db.query("SELECT conrelid::regclass::oid::regclass::text FROM pg_constraint WHERE contype = 'p' AND connamespace = %s::regnamespace", [s])}
        no_pk = [t for t in tables if f"{s}.{t}" not in keyed]
        m.add(2, "3 tables or more besides embedding, each with a primary key", len(core) >= 3 and not no_pk, f"{len(core)} tables; no primary key: {', '.join(no_pk) or 'none'}")
        m.add(2, "2 foreign keys or more", con("f") >= 2, f"{con('f')} found")
        defaults = db.one("SELECT count(*) FROM pg_attrdef d JOIN pg_class c ON c.oid = d.adrelid WHERE c.relnamespace = %s::regnamespace "
                          "AND pg_get_expr(d.adbin, d.adrelid) NOT LIKE 'nextval%%'", [s])
        m.add(3, "3 CHECK, 1 UNIQUE and 1 DEFAULT or more", con("c") >= 3 and con("u") >= 1 and defaults >= 1, f"{con('c')} CHECK, {con('u')} UNIQUE, {defaults} DEFAULT")
        m.add(1, "1 extra B-tree index or more", any("USING btree" in i for i in index), "none found")
        few = [t for t in tables if db.one(f"SELECT count(*) FROM {s}.{t}") < 10]
        m.add(2, "10 sample rows or more in every table", tables and not few, "too few rows: " + ", ".join(few))
        bad, text = [], ""
        for v in views:
            text += db.one("SELECT pg_get_viewdef(%s::regclass)", [f"{s}.{v}"]) + "\n"
            try:
                if not db.query(f"SELECT 1 FROM {s}.{v} LIMIT 1"):
                    bad.append(f"{v} returns no rows")
            except psycopg.Error as exc:
                bad.append(f"{v}: {message(exc)}")
        for label, pattern in (("JOIN", r"\bJOIN\b"), ("GROUP BY", r"\bGROUP BY\b"), ("a JSONB value", r"->|@>|jsonb_|#>|@\?")):
            if not re.search(pattern, text):
                bad.append(f"no view uses {label}")
        m.add(2, "2 views or more that return rows, using JOIN, GROUP BY and a JSONB value", len(views) >= 2 and not bad, f"{len(views)} views; " + "; ".join(bad))
        m.add(2, "1 function, 2 procedures and 1 trigger or more", funcs and len(procs) >= 2 and triggers, f"{len(funcs)} functions, {len(procs)} procedures, triggers on {len(triggers)} tables")

        # NoSQL: a JSONB document column with rules and an index
        docs = db.query("""SELECT c.relname, a.attname,
              EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'c' AND a.attnum = ANY (k.conkey)),
              EXISTS (SELECT 1 FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid JOIN pg_am am ON am.oid = x.relam
                      WHERE i.indrelid = c.oid AND am.amname = 'gin' AND a.attnum = ANY (i.indkey::int2[]))
            FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
            WHERE c.relnamespace = %s::regnamespace AND c.relkind = 'r' AND a.atttypid = 'jsonb'::regtype AND NOT a.attisdropped""", [s])
        m.add(4, "1 JSONB column or more, with a CHECK and a GIN index", any(d[2] and d[3] for d in docs),
              "; ".join(f"{t}.{c}: CHECK {'yes' if k else 'no'}, GIN {'yes' if g else 'no'}" for t, c, k, g in docs) or "no JSONB column")

        # AI: vectors
        columns = {r[0]: r[1] for r in db.query("SELECT a.attname, format_type(a.atttypid, a.atttypmod) FROM pg_attribute a WHERE a.attrelid = to_regclass(%s) AND a.attnum > 0", [f"{s}.embedding"])}
        typed = re.fullmatch(r"(?:public\.)?vector\((\d+)\)", columns.get("embedding", ""))
        hnsw = any("USING hnsw" in i and "vector_cosine_ops" in i for i in index)
        m.add(3, "Table embedding (item_id, model_id, embedding vector(n), n of 3 or more) with an HNSW cosine index",
              {"item_id", "model_id"} <= set(columns) and typed and int(typed[1]) >= 3 and hnsw, f"columns: {columns or 'table not found'}; HNSW cosine index: {'yes' if hnsw else 'no'}")
        try:
            why = check_similar(db, s)
        except Exception as exc:
            why = message(exc)
        m.add(4, "find_similar returns the nearest items by cosine similarity", not why, why)

        # security: RBAC
        try:
            real, wanted = rights(db, s, roles), read_matrix(folder / "access_matrix.csv")
            gaps = compare(wanted, real) if wanted else ["access_matrix.csv is empty"]
        except (ValueError, psycopg.Error) as exc:
            real, gaps = {}, [message(exc)]
        m.add(5, "The database gives exactly the rights in the access matrix", not gaps, f"{len(gaps)} differences: " + "; ".join(gaps[:4]))
        public = [r[0] for r in db.query("""
            SELECT DISTINCT c.relname FROM pg_class c, aclexplode(c.relacl) x WHERE c.relnamespace = %(s)s::regnamespace AND x.grantee = 0
            UNION SELECT DISTINCT p.proname FROM pg_proc p, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) x
            WHERE p.pronamespace = %(s)s::regnamespace AND x.grantee = 0""", dict(s=s))]
        definer = db.query("SELECT proname, prokind::text, EXISTS (SELECT 1 FROM unnest(proconfig) c WHERE c LIKE 'search_path=%%') FROM pg_proc "
                           "WHERE pronamespace = %s::regnamespace AND prosecdef", [s])
        unsafe = [d[0] for d in definer if not d[2]]
        m.add(2, "Nothing is open to PUBLIC, and 1 SECURITY DEFINER procedure or more has a fixed search_path",
              any(d[1] == "p" for d in definer) and not public and not unsafe,
              f"open to PUBLIC: {', '.join(public) or 'none'}; SECURITY DEFINER: {', '.join(d[0] for d in definer) or 'none'}; without search_path: {', '.join(unsafe) or 'none'}")
        why = check_sensitive(db, s, roles, real, member.get("sensitive_column", ""))
        m.add(2, "The sensitive column is hidden from a role that can read other data", not why, why)

        # the student's own tests
        tests, problem = load_tests(folder / "6_tests.sql")
        for points, kind, minimum, used, title in (
            (2, "ACCEPT", 2, procs, "ACCEPT: procedures do their work"),
            (3, "REJECT", 2, procs, "REJECT: procedures refuse bad requests"),
            (1, "CONSTRAINT", 2, (), "CONSTRAINT: tables refuse bad data"),
            (1, "FUNCTION", 1, funcs, "FUNCTION: functions return the right value")):
            ok, why = tests_result(db, tests, kind, minimum, used)
            m.add(points, title, ok, problem or why)
        ok, why = tests_result(db, tests, "TRIGGER", 1)
        if ok:
            still = [t["title"] for t in tests if t["kind"] == "TRIGGER" and run_test(db, t, triggers_off=triggers)[0]]
            if still or not triggers:
                ok, why = False, "still passes with the trigger switched off: " + ", ".join(still)
        m.add(3, "TRIGGER: the trigger works, and its test really depends on it", ok, problem or why)
        results = [tests_result(db, tests, kind, 1) for kind in ("DENIED", "ALLOWED")]
        m.add(2, "DENIED and ALLOWED: roles are refused and accepted correctly", all(r[0] for r in results), problem or "; ".join(r[1] for r in results if r[1]))
    return m


def check_sensitive(db, s, roles, real, column):
    if not re.fullmatch(r"\w+\.\w+", column):
        return "write sensitive_column in project.json as table.column"
    table, col = column.split(".")
    if not db.one("SELECT count(*) FROM pg_attribute WHERE attrelid = to_regclass(%s) AND attname = %s", [f"{s}.{table}", col]):
        return f"{s}.{column} does not exist"
    holders = [r[0] for r in db.query("SELECT c.relname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
                                      "WHERE c.relnamespace = %s::regnamespace AND c.relkind IN ('r','p','v','m') AND a.attname = %s "
                                      "AND (c.relname = %s OR c.relkind IN ('v','m'))", [s, col, table])]
    can = {r for r in roles for h in holders if (h, r) in real and db.one("SELECT has_column_privilege(%s, %s, %s, 'SELECT')", [r, f"{s}.{h}", col])}
    readers = {r for (o, r), p in real.items() if any(x.startswith("SELECT") for x in p)}
    if not can:
        return "no role can read it"
    return "" if readers - can else "every role that can read this module can also read it"


# ---------- the three modules together ----------
def check_group(server, repo, project):
    m, repo = Marks(), Path(repo)
    schemas = [x["schema"] for x in project["members"]]
    with TempDb(server) as db:
        errors = db.build(repo / "shared" / "1_roles.sql")
        for x in project["members"]:
            errors += build_module(db, repo / x["folder"])
        for name in SHARED_FILES:
            errors += db.build(repo / "shared" / name)
        absent = [s for s in schemas if not db.one("SELECT to_regnamespace(%s) IS NOT NULL", [s])]
        m.add(4, "Complete database builds without errors", not errors and not absent, "; ".join(errors[:5]) or "schemas not created: " + ", ".join(absent))
        links = db.query("SELECT a.relnamespace::regnamespace::text, b.relnamespace::regnamespace::text FROM pg_constraint k "
                         "JOIN pg_class a ON a.oid = k.conrelid JOIN pg_class b ON b.oid = k.confrelid "
                         "WHERE k.contype = 'f' AND a.relnamespace <> b.relnamespace AND k.convalidated")
        alone = [s for s in schemas if s not in {x for pair in links for x in pair}]
        m.add(3, "2 foreign keys or more between modules, every module linked", len(links) >= 2 and not alone, f"{len(links)} found; not linked: {', '.join(alone) or 'none'}")

        roles = db.roles()
        risky = [r[0] for r in db.query("SELECT rolname FROM pg_roles WHERE rolname = ANY (%s) AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication)", [roles])]
        present = [s for s in schemas + ["shared"] if db.one("SELECT to_regnamespace(%s) IS NOT NULL", [s])]
        view = {r: set() for r in roles}
        for s in present:
            for (o, r), p in rights(db, s, roles).items():
                view[r] |= {(s, o, x) for x in p}
        same = [f"{a} = {b}" for i, a in enumerate(roles) for b in roles[i + 1:] if view[a] == view[b]]
        empty = [r for r in roles if not view[r]]
        m.add(3, "3 roles or more, NOLOGIN, without special powers, each with different rights", len(roles) >= 3 and not (risky or same or empty),
              f"roles: {', '.join(roles) or 'none'}; LOGIN or special powers: {', '.join(risky) or 'none'}; same rights: {', '.join(same) or 'none'}; no rights: {', '.join(empty) or 'none'}")

        code = db.query("SELECT proname, prokind::text, pg_get_functiondef(oid) FROM pg_proc WHERE pronamespace = 'shared'::regnamespace AND prokind IN ('f','p') AND prorettype <> 'trigger'::regtype")
        uses = lambda text: {s for s in schemas if re.search(rf"\b{s}\.", strip_comments(text))}
        procs = [n for n, k, t in code if k == "p" and len(uses(t)) >= 2]
        tests, problem = load_tests(repo / "shared" / "4_tests.sql")
        results = [tests_result(db, tests, kind, 1, procs) for kind in ("ACCEPT", "REJECT")]
        m.add(3, "Shared procedure works across 2 modules and refuses a bad request", procs and all(r[0] for r in results),
              problem or "; ".join(r[1] for r in results if r[1]) or "no procedure in shared uses 2 modules")
        mixed = [n for n, k, t in code if k == "f" and re.search(r"<=>", t) and re.search(r"->|@>|@\?|\?", strip_comments(t)) and re.search(r"\bJOIN\b", t, re.I)]
        ok, why = tests_result(db, tests, "FUNCTION", 1, mixed[:1])
        m.add(2, "Shared search function combines JOIN, JSONB and vector distance", mixed and ok, problem or why if mixed else "no function in shared uses JOIN, a JSONB operator and <=>")
        ok, why = tests_result(db, tests, "CONCURRENT", 1, procs)
        m.add(3, "CONCURRENT: two users cannot take the same thing", ok and procs, problem or why or "no shared procedure")
    docs = repo / "docs"
    missing = [n for n in ("proposal.md", "module1.md", "module2.md", "module3.md", "decisions.md") if not (docs / n).is_file()]
    if not any((docs / f"erd.{e}").is_file() for e in ("png", "jpg", "pdf", "svg")):
        missing.append("erd.png")
    m.add(2, "Documents and ER diagram are present", not missing, "missing: " + ", ".join(missing))
    return m


def check_repo(server, repo):
    project = load_project(repo)
    def safely(total, work):
        try:
            return work().pack()
        except Exception as exc:  # one broken module never stops the others
            return dict(score=0, total=total, items=[dict(title="Check could not finish", points=total, ok=False, reason=message(exc))])
    return dict(topic=project.get("topic", ""),
                members=[{**x, **safely(50, lambda: check_module(server, repo, x))} for x in project["members"]],
                group=safely(20, lambda: check_group(server, repo, project)))


def show(result):
    for title, block in [(f"{x['folder']} ({x['schema']}), {x.get('name', '')}", x) for x in result["members"]] + [("Group work", result["group"])]:
        print(f"\n{title}: {block['score']}/{block['total']}")
        for i in block["items"]:
            print(f"  {'PASS' if i['ok'] else 'FAIL'}  [{i['points']}] {i['title']}" + (f"\n        {i['reason']}" if i["reason"] else ""))


def make_server(args):
    password = os.environ.get("CHECK_DB_PASSWORD")
    if not password:
        raise SystemExit("Set the CHECK_DB_PASSWORD environment variable first (see README).")
    server = Server(args.host, args.port, password)
    server.wait()
    return server


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=54330)
    ap.add_argument("--json")
    args = ap.parse_args()
    try:
        load_project(args.repo)
    except (ValueError, OSError) as exc:
        raise SystemExit(f"project.json problem: {exc}")
    result = check_repo(make_server(args), args.repo)
    show(result)
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    sys.exit(0 if all(b["score"] == b["total"] for b in result["members"] + [result["group"]]) else 1)


if __name__ == "__main__":
    main()
