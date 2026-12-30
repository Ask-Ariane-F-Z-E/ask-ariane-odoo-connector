"""The SQL checker for live reads (POST /askariane/read).

A port of Ask Ariane's own checker, so this Odoo refuses exactly what Ask
Ariane refuses before it sends a query. Ask Ariane checks first; this is the
second, independent check, inside the customer's Odoo.

Copied from the arjun-os repository at commit 7a5ff3de8 (branch dev, 26 Nov
2026):
  * backend/services/staff_odoo_sql.py (last changed in 187377ad8): the
    constants, _lex, _walk and secret_table_named, verbatim;
  * backend/services/sql_service.py (last changed in c888c6289): SQL_NOT_A_READ,
    verbatim;
  * backend/routers/terminal.py, the staff branch of query_odoo: the checks
    run before the table walk (SELECT/WITH only, one statement, not_a_read,
    company_id, the pay tables), in the same order.

18.0.0.5.0 (27 Nov 2026), review B1 of T-064: _ROW_FUNCTIONS,
_ROW_FUNCTION_LIKE, _function_in_field_notation and their check in _walk
are copied verbatim from the arjun-os working tree of branch
fix/b1-sql-checker-whole-row (backend/services/staff_odoo_sql.py, NOT yet
committed when copied): re-copy once that commit lands. Added here only:
a bracket left open at the end is refused, because the live read wraps the
statement in brackets of its own (models/live_read.py).

Not copied, on purpose: the HR widening (odoo_staff_rights, staff_query,
scope_hr_tables). No HR table is readable here; HR_TABLES is kept only so an
HR table name used as an alias or a column is refused, as it is there.
Change the source first, then copy it here; do not tune this file alone.

It is NOT a SQL parser. It is a tokenizer with a short list of things it
understands; every other shape is a refusal. The source file's docstring says
what is refused and why.
"""

from __future__ import annotations

import re

# Business tables a staff role may read. Explicit names, no prefixes: a
# prefix would let in whatever a module installs under it later.
BUSINESS_TABLES = frozenset({
    # sales
    "sale_order", "sale_order_line",
    # products and prices
    "product_product", "product_template", "product_category",
    "product_pricelist", "product_pricelist_item", "uom_uom",
    # stock
    "stock_quant", "stock_move", "stock_move_line", "stock_picking",
    "stock_warehouse", "stock_location",
    # invoices (account_payment stays closed: it is on the pay/wealth list)
    "account_move", "account_move_line",
    # customers and the people who own them (rep and lead-gen agent names)
    "res_partner", "res_users",
    # CRM
    "crm_lead", "crm_stage", "crm_team",
    "utm_source", "utm_medium", "utm_campaign",
    # reference data
    "res_currency", "res_country", "res_country_state",
})

# Functions a business-figures query uses. Anything else followed by "(" is
# refused, whatever it is.
SAFE_FUNCTIONS = frozenset({
    "count", "sum", "avg", "min", "max", "coalesce", "nullif", "greatest",
    "least", "round", "abs", "ceil", "ceiling", "floor", "mod", "power",
    "date_trunc", "date_part", "extract", "to_char", "to_date", "age", "now",
    "lower", "upper", "initcap", "trim", "btrim", "ltrim", "rtrim", "length",
    "concat", "substring", "substr", "left", "right", "split_part", "replace",
    "position", "string_agg", "array_agg", "bool_or", "bool_and",
    "row_number", "rank", "dense_rank", "lag", "lead", "first_value",
    "last_value", "ntile", "percent_rank", "cume_dist",
})

# Types that may follow `::`.
CAST_TYPES = frozenset({
    "int", "integer", "bigint", "smallint", "numeric", "decimal", "float",
    "real", "text", "varchar", "date", "timestamp", "timestamptz", "boolean",
    "interval", "money",
})

# Words this checker understands. Everything that is not one of these, a
# safe function, a cast type or a table on the list is treated as a column
# or an alias name -- and the checks below decide what such a name may do.
KEYWORDS = frozenset({
    "select", "from", "where", "and", "or", "not", "in", "is", "null", "as",
    "on", "join", "left", "right", "inner", "outer", "full", "cross",
    "natural", "group", "by", "order", "asc", "desc", "nulls", "first",
    "last", "having", "limit", "offset", "distinct", "case", "when", "then",
    "else", "end", "between", "like", "ilike", "exists", "union", "all",
    "intersect", "except", "with", "true", "false", "interval", "date",
    "timestamp", "current_date", "current_timestamp", "over", "partition",
    "filter", "any", "some", "cast", "rows", "range", "preceding",
    "following", "unbounded", "current", "row", "within", "using", "fetch",
    "next", "year", "month", "day", "week", "quarter", "hour", "minute",
    "dow", "epoch", "isodow", "doy",
})

# Reserved words a business SELECT has no use for. Each is refused outright.
# TABLE is the one that matters most: `(TABLE res_partner_bank)` reads a
# table with no FROM in sight.
REFUSED_WORDS = frozenset({
    "table", "lateral", "only", "recursive", "materialized", "into", "for",
    "variadic", "collate", "current_user", "session_user", "current_role",
    "user", "system_user", "current_catalog", "current_schema", "returning",
    "window", "tablesample", "ordinality", "rollup", "cube", "grouping",
    "array", "row_to_json", "insert", "update", "delete", "copy", "do",
    "execute", "call", "set", "reset", "lock", "listen", "notify", "values",
})

# An identifier that names a secret. The first group matches anywhere in the
# word. `pass` and `pwd` match only as a whole part of a name (between `_`,
# start/end or a non-alphanumeric), so ir_mail_server.smtp_pass and a
# `user_pwd` are hits and passage, compass, bypass, passive are not. Missed
# smtp_pass before 14 Oct 2026 (review of #2298).
#
# `key` / `keys` match the same way, as a whole part of a name: the payment
# and API columns are named <something>_key (adyen_hmac_key,
# authorize_transaction_key, authorize_signature_key, stripe_secret_key,
# google_maps_api_key, res_users_apikeys.key), and "api_?key" alone missed
# hmac_key and transaction_key. As a whole part only, so keyword, monkey,
# turnkey, keyboard and hockey are not hits. A bare `key` column is a hit on
# purpose: res_users_apikeys.key and ir_config_parameter.key are the ones that
# matter; ir_ui_view.key (a website view name) is the cost, and no staff
# business table has a column with a `key` part. (Review of #2299.)
_SECRET_WORD = re.compile(
    r"passw|passphrase|secret|token|api_?key|totp|oauth|signup|private_key|credential"
    r"|(?<![a-z0-9])(?:pass|pwd|keys?)(?![a-z0-9])",
    re.IGNORECASE)

# Tables that exist to hold credentials, refused for EVERY caller, owner
# included, wherever the name appears in the statement (a string literal
# too: table_to_xml('ir_mail_server', ...) names its table as one).
#
# Why by table and not by column: a whole-row read carries every column
# without naming any -- `SELECT m::text FROM ir_mail_server m`, `json_agg(m)`,
# `row_to_json(m)`, `to_jsonb(m)`, `concat(m)`, `format('%s', m)`, and plain
# `SELECT m FROM ir_mail_server m` all return smtp_pass in clear. That list of
# forms has no end; the table name has to be in the text for the table to be
# read (query_to_xml, table_to_xml and the other functions that read a table
# handed over as a built-up string are refused by sql_service.not_a_read).
# (Review of #2297-#2299, 14 Oct 2026.)
#
#   ir_mail_server       smtp_user / smtp_pass, in clear
#   fetchmail_server     incoming mail password, in clear
#   ir_config_parameter  database.secret, and every module's API keys
#   payment_provider     card processor keys (payment_acquirer before Odoo 16)
#   payment_token        stored card / mandate tokens
#   res_users_apikeys    API-key hashes
#   auth_*               auth_totp_device, auth_oauth_provider, auth_passkey_*
#   iap_account          account_token for paid Odoo services
#   delivery_carrier     carrier account passwords and keys
#   account_online_*     bank-sync access tokens
#   pg_stat*             pg_stats.most_common_vals is a sample of real column
#                        VALUES (smtp_pass included); pg_stat_activity shows
#                        other sessions' query text, parameters inlined
_SECRET_TABLE = re.compile(
    r"(?<![a-z0-9_])("
    r"ir_mail_server|fetchmail_server|ir_config_parameter"
    r"|payment_provider|payment_acquirer|payment_token|res_users_apikeys\w*"
    r"|auth_[a-z0-9_]+|iap_account|delivery_carrier|account_online_[a-z0-9_]+"
    r"|pg_stat[a-z0-9_]*"
    r")(?![a-z0-9_])",
    re.IGNORECASE)


# `alias.f`, where f is not a column of that row, is the call f(alias):
# Postgres reads field notation as function notation. So `SELECT u.to_json
# FROM res_users u WHERE u.company_id = 1` returns every column of res_users,
# the password hash included, and names none of them -- the secret-word and
# whole-row checks never saw it (found 27 Nov 2026, independent security
# review; register D139). A cast is NOT applied this way: `u.text`, `u.name`
# and `u.varchar` are "column does not exist" on PG16, so a real `name`
# column is not refused.
#
# _ROW_FUNCTIONS is every name that resolved on a row this way in a sweep of
# all 3,155 distinct pg_proc names on PostgreSQL 16.16 with hstore, pg_trgm,
# unaccent, btree_gin, btree_gist, pgcrypto, uuid-ossp, tablefunc, intarray
# and fuzzystrmatch installed (27 Nov 2026): `SELECT x.<name> FROM t x` for
# each, kept when the error was not "column x.<name> does not exist". Some
# then fail for another reason (an OVER clause, an even argument count); they
# are kept, because the next Postgres or a quirk may not fail. A function an
# extension or a schema on GW's Odoo adds that is not in that sweep is not in
# this list: _ROW_FUNCTION_LIKE and SAFE_FUNCTIONS are the margin around it,
# not a proof.
_ROW_FUNCTIONS = frozenset({
    "any_value", "array_agg", "concat", "count", "hash_record", "hstore",
    "json_agg", "json_agg_strict", "json_build_array", "jsonb_agg",
    "jsonb_agg_strict", "jsonb_build_array", "num_nonnulls", "num_nulls",
    "pg_column_compression", "pg_column_size", "pg_typeof", "quote_literal",
    "quote_nullable", "record_out", "record_send", "row_to_json", "to_json",
    "to_jsonb",
    # resolved, then failed for another reason on PG16
    "any_out", "anycompatible_out", "anycompatiblenonarray_out",
    "anyelement_out", "anynonarray_out", "cume_dist", "dense_rank",
    "first_value", "json_build_object", "jsonb_build_object", "lag",
    "last_value", "lead", "mode", "percent_rank", "pg_collation_for", "rank",
})

# Families a row-taking function is named in, so a name the sweep did not
# meet (another version, an extension) is refused too. Costs a column whose
# name happens to fit (an `opt_out`): one rewrite by the model.
_ROW_FUNCTION_LIKE = re.compile(
    r"^(?:to_jsonb?|row_to_json|format|textin|string_agg"
    r"|jsonb?(?:_\w*)?|hstore\w*|concat\w*|xml\w*|record_\w+|quote_\w+|pg_\w+"
    r"|\w+_(?:in|out|send|recv))$")


def _function_in_field_notation(name: str) -> bool:
    """True when `alias.<name>` may be Postgres calling <name>(alias)."""
    return (name in _ROW_FUNCTIONS or name in SAFE_FUNCTIONS
            or bool(_ROW_FUNCTION_LIKE.match(name)))


def secret_table_named(sql: str) -> str | None:
    """The first credential table named anywhere in `sql`, lower-cased, or None."""
    m = _SECRET_TABLE.search(sql or "")
    return m.group(1).lower() if m else None

_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<str>'(?:[^']|'')*')
  | (?P<num>\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\.\d+)
  | (?P<word>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>::|->>|->|<=|>=|<>|!=|\|\||[=<>+\-*/%(),.])
""", re.VERBOSE)

# Words that end a FROM list at their own depth.
_FROM_ENDS = frozenset({
    "where", "group", "having", "order", "limit", "offset", "fetch",
    "union", "intersect", "except",
})

# Words that may follow a table in FROM without being its alias. Any other
# word there IS an alias, keyword or not: Postgres accepts `FROM res_users
# first`, and `SELECT first` would then be the whole row.
_AFTER_TABLE = _FROM_ENDS | frozenset({
    "join", "left", "right", "inner", "full", "cross", "natural", "on",
    "using",
})

# Inside these calls FROM is part of the call, not a table: extract(year
# from date_order), substring(x from 2), trim(both from x), position(a in b).
_FROM_INSIDE = frozenset({"extract", "substring", "trim", "position"})


def _lex(sql: str) -> tuple[list[tuple[str, str]] | None, list[tuple[int, int]], str]:
    """([(kind, value)] with words lower-cased, [(start, end)] of each token
    in `sql`, ""), or (None, [], reason)."""
    out: list[tuple[str, str]] = []
    spans: list[tuple[int, int]] = []
    pos = 0
    while pos < len(sql):
        if sql.startswith(("--", "/*"), pos):
            return None, [], "a comment"
        m = _TOKEN.match(sql, pos)
        if not m:
            return None, [], f"the character {sql[pos]!r}"
        kind = m.lastgroup
        if kind != "ws":
            text = m.group()
            out.append((kind, text.lower() if kind == "word" else text))
            spans.append((m.start(), m.end()))
        pos = m.end()
    return out, spans, ""


def _tokens(sql: str) -> tuple[list[tuple[str, str]] | None, str]:
    """[(kind, value)] with words lower-cased, or (None, reason)."""
    toks, _spans, why = _lex(sql)
    return toks, why



# From backend/services/odoo_staff_rights.py (commit 7a5ff3de8). Never added to
# the allowed tables here: listed only so _walk refuses these names anywhere
# but as a FROM item, which BUSINESS_TABLES then refuses.
DIRECTORY_TABLES = frozenset({"hr_employee_public", "hr_department", "hr_job"})
HR_OFFICER_TABLES = frozenset({"hr_employee"})
HR_TABLES = DIRECTORY_TABLES | HR_OFFICER_TABLES


def refusal(sql: str) -> str | None:
    """None when the table walk lets `sql` through; otherwise what was refused.
    As the source's refusal(sql) with no extra tables: the business tables only."""
    return _check(sql)[0]


def _check(sql: str) -> tuple[str | None, list[tuple[int, bool]], list, list]:
    """(why refused or None, [(token index, has alias)] of every HR table read
    as a FROM item, tokens, token spans)."""
    allowed = BUSINESS_TABLES
    hr_refs: list[tuple[int, bool]] = []
    if "\\" in sql:
        return "a backslash", hr_refs, [], []
    toks, spans, why = _lex(sql)
    if toks is None:
        return why, hr_refs, [], []
    why = _walk(toks, allowed, HR_TABLES, hr_refs)
    return why, hr_refs, toks, spans


def _walk(toks: list[tuple[str, str]], allowed: frozenset[str],
          hr_tables: frozenset[str], hr_refs: list[tuple[int, bool]]) -> str | None:
    """The table walk. Appends to `hr_refs` each HR table read as a FROM item."""
    words = [v for k, v in toks if k == "word"]
    if "company_id" not in words:
        return "no company_id filter"
    for w in words:
        if w in REFUSED_WORDS:
            return f"the word {w.upper()}"
        if _SECRET_WORD.search(w):
            return f"the column {w}"

    def kind(i):
        return toks[i][0] if 0 <= i < len(toks) else ""

    def val(i):
        return toks[i][1] if 0 <= i < len(toks) else ""

    tables: set[str] = set()       # tables read, by name
    row_names: set[str] = set()    # names that stand for a whole row
    named_at: set[int] = set()     # token positions where such a name is defined
    ctes: set[str] = set()         # CTEs whose bodies are finished
    pending_cte: dict[int, str] = {}   # depth of the body -> CTE name
    openers: list[str] = []        # the word before each open "("
    in_from: dict[int, bool] = {}  # depth -> inside a FROM list
    subquery_items: set[int] = set()   # depths of subqueries used as FROM items
    depth = 0

    def from_item(i: int) -> str | None:
        """Check the FROM item starting at token i. None when it is fine."""
        if val(i) == "(":
            # A subquery: its own FROM is checked when reached, and its
            # alias is read when its bracket closes. Only a subquery: a
            # bracketed join -- `FROM (account_payment p CROSS JOIN res_users
            # u)` -- puts its first table after "(" where no FROM or JOIN
            # precedes it, so that table was never checked (found 14 Oct 2026).
            if val(i + 1) != "select":
                return "a bracketed FROM item that is not a SELECT"
            subquery_items.add(depth + 1)
            return None
        if kind(i) != "word" or val(i) in KEYWORDS:
            return f"an unreadable FROM item {val(i)!r}"
        name = val(i)
        if val(i + 1) == ".":
            return f"a schema-qualified table {name}.{val(i + 2)}"
        if val(i + 1) == "(":
            return f"a function in FROM {name}"
        if name not in allowed and name not in ctes:
            return f"the table {name}"
        tables.add(name)
        row_names.add(name)
        named_at.add(i)
        if name in hr_tables:
            nxt = val(i + 1)
            hr_refs.append((i, nxt == "as" or (kind(i + 1) == "word"
                                               and nxt not in _AFTER_TABLE)))
        _alias(i + 1)
        return None

    def _alias(j: int) -> None:
        """Record the alias that starts at token j, if there is one."""
        if val(j) == "as":
            j += 1
        elif val(j) in _AFTER_TABLE:
            return
        if kind(j) == "word":
            row_names.add(val(j))
            named_at.add(j)

    for i, (k, v) in enumerate(toks):
        if k == "op":
            if v == "(":
                prev = val(i - 1) if kind(i - 1) == "word" else ""
                openers.append(prev)
                depth += 1
            elif v == ")":
                if depth == 0:
                    return "an unbalanced bracket"
                in_from.pop(depth, None)
                name = pending_cte.pop(depth, None)
                if name:
                    ctes.add(name)
                openers.pop()
                closes_item = depth in subquery_items
                subquery_items.discard(depth)
                depth -= 1
                if closes_item:
                    _alias(i + 1)
            elif v == "," and in_from.get(depth):
                bad = from_item(i + 1)
                if bad:
                    return bad
            elif v == "*":
                # count(*) and multiplication only. SELECT *, t.* and
                # (*) anywhere else return every column of a row.
                if val(i - 1) == "(" and val(i + 1) == ")" and val(i - 2) == "count":
                    continue
                operand_before = kind(i - 1) in ("word", "num", "str") or val(i - 1) == ")"
                operand_after = kind(i + 1) in ("word", "num", "str") or val(i + 1) == "("
                if (not operand_before or not operand_after
                        or val(i - 1) in KEYWORDS or val(i + 1) in KEYWORDS
                        or val(i - 1) == "."):
                    return "SELECT * (name the columns)"
            elif v == "::":
                if kind(i + 1) != "word" or val(i + 1) not in CAST_TYPES:
                    return f"a cast to {val(i + 1)!r}"
            continue

        if k != "word":
            continue

        # Whatever stands before the dot: a table, an alias, a CTE, a
        # subquery's alias or a schema all read the same way here.
        if val(i - 1) == "." and _function_in_field_notation(v):
            q = val(i - 2)
            return (f"{q}.{v}, which Postgres reads as {v}({q}), the whole "
                    "row (name the columns)")

        if v == "with" and depth > 0:
            return "a WITH inside a subquery"
        if val(i + 1) == "as" and val(i + 2) == "(":
            if depth > 0:
                return "a WITH inside a subquery"
            pending_cte[depth + 1] = v
            row_names.add(v)
            named_at.add(i)
            continue

        if v in ("from", "join"):
            if v == "from" and openers and openers[-1] in _FROM_INSIDE:
                continue
            if v == "from" and val(i - 1) == "distinct" and val(i - 2) in ("is", "not"):
                continue
            bad = from_item(i + 1)
            if bad:
                return bad
            in_from[depth] = True
            continue
        if v in _FROM_ENDS:
            in_from[depth] = False
            continue

        if val(i + 1) == "(":
            is_type = v in CAST_TYPES and val(i - 1) in ("::", "as")
            if v not in SAFE_FUNCTIONS and v not in KEYWORDS and not is_type:
                return f"the function {v}()"

    # A table or alias used as a value, not as `alias.column`, is a whole row.
    # A word right after AS is a name being given (`rep.name AS rep`), never
    # a value read. This also refuses a bare alias handed to a function
    # (concat(u), format('%s', u)); `u.*` is refused as SELECT * above.
    for i, (k, v) in enumerate(toks):
        if (k == "word" and v in row_names and i not in named_at
                and val(i + 1) != "." and val(i - 1) != "as"):
            return f"the whole row of {v} (name the columns)"
    # Every other place an HR table name appears is refused: the company scope
    # is put on FROM items only, so a name this walk did not see read as one
    # (an alias named hr_employee, a column, anything new) is not understood.
    # `hr_employee.name` stays: the scoped item keeps the name as its alias.
    ref_at = {j for j, _ in hr_refs}
    for i, (k, v) in enumerate(toks):
        if k == "word" and v in hr_tables and i not in ref_at:
            if val(i + 1) == "." and val(i - 1) != ".":
                continue
            return f"{v} used other than as a table or a column qualifier"
    # A bracket left open would close on the live read's own wrapper,
    # SELECT * FROM (<sql>) AS q LIMIT n, and change what it means.
    if depth:
        return "an unbalanced bracket"
    if not tables:
        return "no table on the business list"
    return None


# From backend/services/sql_service.py (commit 7a5ff3de8), verbatim.
# SELECTs that are not reads: they stop other sessions, take locks that outlive
# the query, reach other servers or the server's own disk. A list of built-in
# names, and not a wall — the wall is a database login that cannot do these
# things, which the Odoo tools do not have yet.
SQL_NOT_A_READ = re.compile(
    # stop or signal another session; reload or rotate the server
    r"\b(?:pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile"
    # locks and settings that outlive the query; messages out; holding a connection
    r"|pg_(?:try_)?advisory_\w+|set_config|pg_notify|pg_logical_\w+|pg_sleep\w*"
    # other servers, large objects, the server's own disk
    r"|dblink\w*|lo_(?:import|export|unlink|put|from_bytea|creat|create|open|truncate\w*)|lowrite"
    r"|pg_read_(?:binary_)?file|pg_ls_\w+|pg_stat_file|http_(?:get|post|put|patch|delete|head)"
    # changes a rollback does not undo: index upkeep, replication slots,
    # sequence and random-number state
    r"|brin_\w+|gin_clean_pending_list|pg_\w*replication_slot\w*|nextval|setval|setseed"
    # wipes the server's statistics counters (and with them the evidence of
    # what ran); pg_stat_reset_shared / _single_table_counters / _slru / ...
    r"|pg_stat_reset\w*|pg_stat_statements_reset"
    # functions that run a SQL string they are handed. With one of these, any
    # name above can be written as 'pg_' || 'sleep' and never appear in the text.
    r"|query_to_xml\w*|cursor_to_xml\w*|ts_stat|ts_rewrite|crosstab\w*|xpath_table"
    # functions that read a whole table (or schema, or database) they are
    # handed by NAME -- a name that can be built up as a string, so no check
    # on table names in the text can see which table it is
    r"|table_to_xml\w*|schema_to_xml\w*|database_to_xml\w*)\b"
    # U&"pg\005Fsleep" is pg_sleep to the server and not to the pattern above
    r"|\bU&['\"]",
    re.IGNORECASE)


def not_a_read(sql: str) -> bool:
    """True when a SELECT would do more than read rows."""
    return bool(SQL_NOT_A_READ.search(sql))


# The staff branch of query_odoo in backend/routers/terminal.py (commit
# 7a5ff3de8), in its order. commissions_ is the commissions module: pay.
_PAY_TABLES = ("hr_payslip", "account_payment", "hr_contract", "commissions_")


def check(sql):
    """(the statement to run, None) or (None, why it was refused).

    The statement to run is `sql` stripped of spaces and of a trailing ';',
    as Ask Ariane runs it. Everything else is the refusal."""
    if not isinstance(sql, str):
        return None, "no SQL text"
    sql = sql.strip().rstrip(";").strip()
    if not sql.upper().startswith(("SELECT", "WITH")):
        return None, "only SELECT/WITH statements are allowed"
    # One statement cannot commit: "SELECT 1; COMMIT; UPDATE ..." can.
    if ";" in sql:
        return None, "one statement only"
    if not_a_read(sql):
        return None, "a function that changes or controls the database server"
    sql_upper = sql.upper()
    if "COMPANY_ID" not in sql_upper:
        return None, "no company_id filter"
    if any(t.upper() in sql_upper for t in _PAY_TABLES):
        return None, "a pay table"
    secret = secret_table_named(sql)
    if secret:
        return None, f"the credential table {secret}"
    why = refusal(sql)
    if why:
        return None, why
    return sql, None
