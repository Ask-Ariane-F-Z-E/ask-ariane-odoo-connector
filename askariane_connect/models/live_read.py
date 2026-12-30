"""Live reads: Ask Ariane asks this Odoo one read-only SQL query at a time
(POST /askariane/read, contract T-064).

The on/off switch lives on Ask Ariane's side: the Ask Ariane account owner
turns "Live data" on there. This Odoo answers only a request that is signed
with Ask Ariane's platform read key (stored from its ack and snapshot
replies), for this very connection (key id, generation, pinned origin),
fresh (+-300 s) and never seen before (nonce).

Checks run in this order:
  1. the headers are well formed; then ONE read-only SELECT on
     ir_config_parameter for the four stored values the signature is
     checked with (key id, pinned origin, read key id, read public key).
     That lookup is the only database work before the signature passes: the
     signature cannot be checked without the key it is checked with, nor the
     origin it covers. Then the signature, then the timestamp (+-300 s);
  2. only then the rest of the connection: connected and active, address
     still the pinned one, key id and generation the stored ones;
  3. the nonce is new: inserted and committed on its own cursor;
  4. at least one company was approved at connect;
  5. the SQL checker (read_sql.py, a copy of Ask Ariane's own);
  6. one read at a time and at most READS_PER_MINUTE a minute in this
     database, else 429 busy (below);
  7. the query runs on a fresh cursor, scoped to the approved companies
     (below), in a READ ONLY transaction with a 10 s statement timeout,
     wrapped as SELECT * FROM (<sql>) AS q LIMIT max_rows + 1 and read
     through a server-side cursor, so neither Postgres nor this Odoo holds
     more than max_rows + 1 rows; the transaction is rolled back.

Rate limit (18.0.0.5.0). The read transaction first takes
pg_try_advisory_xact_lock(READ_LOCK_KEY): advisory locks are per database,
so a second read in flight in this database gets 429 busy, never a wait. The
lock goes with the rollback. Then it counts the read-log rows of the last 60
seconds (busy refusals not counted, so a caller that retries does not lock
itself out) and refuses the read when READS_PER_MINUTE are there already.
A read's log row is committed just after its lock is released, so a read
that starts in that instant from a second caller may not count it: the
limit is exact for one caller at a time, off by at most one per overlap
otherwise. The checker still refuses every advisory-lock function in the
customer's SQL (read_sql.SQL_NOT_A_READ); this lock is taken by this code.

Company scope (18.0.0.3.0). Before the query runs, the same transaction
creates one temporary view per business table, under the table's own name:
CREATE TEMPORARY VIEW sale_order AS SELECT <columns> FROM public.sale_order
WHERE company_id IN (<approved>). Postgres looks an unqualified table name up in
the session's temporary schema first, so whatever the SQL is, every business
table it names is the view, never the table. The checker refuses a
schema-qualified name (public.sale_order, pg_temp.sale_order) and a quoted
one, so the table itself cannot be named. Each name is then checked to
resolve to its view; if one does not, nothing runs.
  * SHARED_WHEN_NULL: for these tables a NULL company_id means "every
    company", as in Odoo's own multi-company rules, so those rows stay
    visible. In every other table a NULL company is hidden.
  * SCOPED_THROUGH: product_product has no company_id in Odoo 18; it is
    scoped through its template.
  * Tables with no company_id (currencies, countries, states, units,
    product categories, UTM sources and mediums, CRM stages) hold no one
    company's records: their view keeps every row.
  * Columns (18.0.0.5.0, review B1 of T-064): every view lists its columns
    from pg_attribute and leaves out each one whose name is a secret by the
    checker's own rule (read_sql._SECRET_WORD: password, token, secret, key,
    totp, oauth, signup ...) or by HIDDEN_COLUMN (signature, hash, salt,
    nonce, otp). Not SELECT *: on Postgres 16 `SELECT u.to_json FROM
    res_users u` returns the whole row, password included, and so do
    u.to_jsonb, p.concat and other spellings the checker may not know. A
    whole row of a view holds only the columns the view has, so no spelling
    of it can carry a credential column. This holds for every business
    table, company-scoped or not, res_users and res_partner included.
  * security_barrier: the approved-company filter is applied before any
    condition the query adds, so an error message (a failed cast, a division
    by zero) cannot carry a value from a company that was not approved.
Postgres refuses CREATE VIEW in a READ ONLY transaction (checked on 16.15),
so the views are made first and the transaction is then switched to READ
ONLY, which Postgres allows at any point. Switching back is refused once a
query has run ("transaction read-write mode must be set before any query"),
and SET is refused by the checker anyway. The rollback drops the views, so
nothing outlives the read.
Every outcome after the signature is written to the read log on its own
cursor: when, sha256 of the SQL, row count, milliseconds, outcome. Never the
SQL text, never a row.
"""
import datetime as dt
import decimal
import json
import logging
import math
import re
import time
import uuid

import psycopg2
from psycopg2 import errorcodes

from odoo import SUPERUSER_ID, api, fields, models
from odoo.tools import SQL

from . import read_sql, wire
from .connect_service import P_KEY_ID, P_ORIGIN, P_READ_KEY_ID, P_READ_PUBLIC_KEY, parse_iso

_logger = logging.getLogger(__name__)

# The statement timeout, in milliseconds. Ask Ariane's own query_odoo uses
# 10 s (backend/routers/terminal.py). A module constant so a test can lower it.
STATEMENT_TIMEOUT_MS = 10000
IDLE_TIMEOUT_MS = 15000
NONCE_KEEP = '1 hour'           # well past the +-300 s window a nonce can be replayed in
GENERATION_RE = re.compile(r'^[1-9][0-9]{0,8}$')
TS_RE = re.compile(r'^[0-9]{1,12}$')
KEY_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,128}$')
# The stored values the signature is checked with: the one read before it.
SIGNATURE_PARAMS = (P_KEY_ID, P_ORIGIN, P_READ_KEY_ID, P_READ_PUBLIC_KEY)
# At most this many reads a minute in this database, one at a time. Module
# constants so a test can change them.
READS_PER_MINUTE = 30
# Fixed key of the one-read-at-a-time advisory lock ('AARD' in ASCII).
READ_LOCK_KEY = 0x41415244
# Column names a view leaves out on top of the checker's secret-word rule.
HIDDEN_COLUMN = re.compile(r'signature|hash|nonce|(?<![a-z0-9])(?:salt|otp)(?![a-z0-9])',
                           re.IGNORECASE)

# Business tables whose NULL company_id means "shared by every company", as in
# Odoo's own multi-company record rules for them. Any other table with a
# company_id hides its NULL-company rows: a sale order, an invoice or a stock
# move with no company could be any company's. Chosen by name, not by the
# column's NULL constraint: account_move.company_id is nullable in the schema.
SHARED_WHEN_NULL = frozenset({
    'res_partner', 'product_template', 'product_pricelist', 'product_pricelist_item',
    'crm_team', 'stock_location', 'utm_campaign',
})
# Business tables with no company_id of their own that are still one
# company's records: table -> (its column, the scoped table that column points to).
SCOPED_THROUGH = {
    'product_product': ('product_tmpl_id', 'product_template'),
}

# partial_company_scope is no longer raised (18.0.0.3.0 scopes reads to the
# approved companies instead). It stays here and in the read-log outcomes:
# Ask Ariane still maps the code, and older read-log rows carry it.
STATUS = {
    'bad_request': 400, 'bad_signature': 401, 'stale': 401, 'not_connected': 403,
    'wrong_generation': 403, 'no_read_key': 403, 'partial_company_scope': 403,
    'not_allowed': 403, 'replay': 409, 'timeout': 408, 'query_error': 422, 'busy': 429,
    'error': 500,
}
OUTCOMES = [(code, code) for code in ('ok',) + tuple(STATUS)]


class ReadError(Exception):
    def __init__(self, code, detail=''):
        super().__init__(code)
        self.code = code
        self.detail = detail


def _json_value(value):
    """One cell as JSON: Decimal as text, dates as ISO, everything else that
    is not plain JSON as its text (Ask Ariane's own tool uses default=str)."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (bytes, memoryview)):
        return bytes(value).hex()
    return str(value)


def _hidden_column(name):
    """True when a view must leave the column out (see the module docstring)."""
    return bool(read_sql._SECRET_WORD.search(name) or HIDDEN_COLUMN.search(name))


def _wrapped(sql, max_rows):
    """The statement that runs: the checked SQL, capped inside Postgres at
    max_rows + 1 rows (one more than returned, to tell "truncated")."""
    return f'SELECT * FROM ({sql}) AS askariane_q LIMIT {int(max_rows) + 1}'


def _canonical(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


class AskArianeConnectReadNonce(models.Model):
    _name = 'askariane.connect.read.nonce'
    _description = 'Ask Ariane live read nonce'
    _log_access = False

    nonce = fields.Char(required=True, readonly=True)
    at = fields.Datetime(required=True, readonly=True)

    _sql_constraints = [('nonce_unique', 'unique(nonce)', 'A nonce is used once.')]


class AskArianeConnectReadLog(models.Model):
    _name = 'askariane.connect.read.log'
    _description = 'Ask Ariane live read'
    _order = 'id desc'
    _log_access = False

    at = fields.Datetime(required=True, readonly=True, default=fields.Datetime.now, string='When')
    sql_sha256 = fields.Char(readonly=True, string='SQL (sha256)')
    rows = fields.Integer(readonly=True)
    ms = fields.Integer(readonly=True, string='Milliseconds')
    outcome = fields.Selection(OUTCOMES, required=True, readonly=True)


class AskArianeConnectRead(models.AbstractModel):
    _name = 'askariane.connect.read'
    _description = 'Ask Ariane live read service'

    # ------------------------------------------------------------- the call

    @api.model
    def _serve(self, headers, body):
        """(HTTP status, reply body bytes, reply signature or None) for one
        POST /askariane/read. ``headers`` is a case-insensitive mapping,
        ``body`` the raw request bytes. Never raises."""
        sql_hash = ''
        stage = 'before_signature'
        try:
            request, conn = self._authenticate(headers, body)
            stage = 'after_signature'
            sql, max_rows = self._parse_body(body)
            sql_hash = wire.sha256_hex(sql)
            self._take_nonce(request['nonce'])
            company_ids = self._approved_companies(conn)
            statement, why = read_sql.check(sql)
            if why:
                raise ReadError('not_allowed', why)
            reply, rows, ms = self._run(statement, max_rows, company_ids)
        except ReadError as error:
            if stage == 'after_signature':
                self._log(sql_hash, error.code, 0, 0)
            _logger.info('askariane_connect: live read refused (%s)', error.code)
            return STATUS[error.code], _canonical({'error': error.code, 'detail': error.detail}), None
        except Exception:
            _logger.exception('askariane_connect: live read failed')
            if stage == 'after_signature':
                self._log(sql_hash, 'error', 0, 0)
            return 500, _canonical({'error': 'error', 'detail': ''}), None
        reply_body = _canonical(reply)
        signature = wire.sign_reply(conn['private_key'], request['nonce'], reply_body)
        self._log(sql_hash, 'ok', rows, ms)
        return 200, reply_body, signature

    # --------------------------------------------- steps 1 and 2 (no write)

    @api.model
    def _authenticate(self, headers, body):
        request = {
            'read_key_id': headers.get('X-Ariane-Read-Key') or '',
            'key_id': headers.get('X-Ariane-Key-Id') or '',
            'generation': headers.get('X-Ariane-Generation') or '',
            'ts': headers.get('X-Ariane-Ts') or '',
            'nonce': headers.get('X-Ariane-Nonce') or '',
            'sig': headers.get('X-Ariane-Sig') or '',
        }
        if not (wire.READ_KEY_ID_RE.match(request['read_key_id'])
                and KEY_ID_RE.match(request['key_id'])
                and GENERATION_RE.match(request['generation'])
                and TS_RE.match(request['ts'])
                and wire.NONCE_RE.match(request['nonce'])
                and request['sig']):
            raise ReadError('bad_request', 'missing or malformed headers')
        if len(body) > wire.READ_MAX_BODY:
            raise ReadError('bad_request', 'body too large')
        # The one database read before the signature (module docstring, step 1).
        stored = self._stored_for_signature()
        origin = stored.get(P_ORIGIN) or ''
        if not (stored.get(P_KEY_ID) and origin):
            raise ReadError('not_connected', 'this Odoo is not connected')
        read_key_id = stored.get(P_READ_KEY_ID) or ''
        read_public = wire.b64_decode_exact(stored.get(P_READ_PUBLIC_KEY) or '', 32)
        if not read_key_id or read_public is None or request['read_key_id'] != read_key_id:
            raise ReadError('no_read_key', 'this Odoo holds no matching read key')
        signature = wire.b64_decode_exact(request['sig'], 64)
        # Signed over the key id and generation the caller sent: once the
        # signature holds, they are compared with the stored ones (step 2).
        message = wire.read_signed_string(read_key_id, request['key_id'], int(request['generation']),
                                          origin, int(request['ts']), request['nonce'], body)
        if signature is None or not wire.verify_ed25519(read_public, signature, message):
            raise ReadError('bad_signature', 'signature does not verify')
        if abs(time.time() - int(request['ts'])) > wire.READ_SKEW:
            raise ReadError('stale', 'timestamp outside +-300 s')
        service = self.env['askariane.connect']
        conn = service._connection()
        if not conn or conn['origin'] != origin or not service._origin_ok(conn['origin']):
            raise ReadError('not_connected', 'this Odoo is not connected')
        expires = parse_iso(conn['expires_at'])
        if expires is not None and expires <= dt.datetime.now(dt.timezone.utc):
            raise ReadError('not_connected', 'the connection key has expired')
        if request['key_id'] != conn['key_id']:
            raise ReadError('not_connected', 'not this connection')
        if int(request['generation']) != conn['generation']:
            raise ReadError('wrong_generation', 'not this key generation')
        return request, conn

    @api.model
    def _stored_for_signature(self):
        """{param: value} of SIGNATURE_PARAMS, in one SELECT. Read straight
        from the table, not through get_param, so it is one query and a
        cached value of another request never stands in for it."""
        icp = self.env['ir.config_parameter'].sudo()
        icp.flush_model(['key', 'value'])   # nothing pending in a real request: no query
        self.env.cr.execute(SQL('SELECT key, value FROM ir_config_parameter WHERE key IN %s',
                                tuple(SIGNATURE_PARAMS)))
        return dict(self.env.cr.fetchall())

    @api.model
    def _parse_body(self, body):
        try:
            data = json.loads(body.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise ReadError('bad_request', 'body is not JSON')
        if not isinstance(data, dict) or set(data) - {'sql', 'max_rows'}:
            raise ReadError('bad_request', 'body must be {"sql", "max_rows"}')
        sql = data.get('sql')
        max_rows = data.get('max_rows', wire.READ_MAX_ROWS)
        if not isinstance(sql, str) or not sql.strip():
            raise ReadError('bad_request', 'sql must be text')
        if (not isinstance(max_rows, int) or isinstance(max_rows, bool)
                or not 1 <= max_rows <= wire.READ_MAX_ROWS):
            raise ReadError('bad_request', 'max_rows must be 1 to 50')
        return sql, max_rows

    # --------------------------------------------------------- steps 3 and 4

    @api.model
    def _take_nonce(self, nonce):
        """Insert the nonce and COMMIT on its own cursor, so a replay is
        refused even while this request is still running."""
        with self.env.registry.cursor() as cr:
            cr.execute("DELETE FROM askariane_connect_read_nonce "
                       "WHERE at < (now() AT TIME ZONE 'UTC') - interval %s", [NONCE_KEEP])
            cr.execute("INSERT INTO askariane_connect_read_nonce (nonce, at) "
                       "VALUES (%s, now() AT TIME ZONE 'UTC') ON CONFLICT (nonce) DO NOTHING RETURNING id",
                       [nonce])
            fresh = cr.fetchone()
        if not fresh:
            raise ReadError('replay', 'nonce already used')

    @api.model
    def _approved_companies(self, conn):
        company_ids = sorted({int(cid) for cid in conn['company_ids']})
        if not company_ids:
            raise ReadError('not_connected', 'no company was approved at connect')
        return company_ids

    @api.model
    def _scope_to_companies(self, cr, company_ids):
        """Shadow every business table with a temporary view of the approved
        companies' rows and of its non-secret columns only (see the module
        docstring). Called before the transaction is made READ ONLY; the
        rollback drops the views. Returns the names shadowed."""
        ids = tuple(int(cid) for cid in company_ids)
        cr.execute("""
            SELECT c.relname, a.attname FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
              JOIN pg_attribute a ON a.attrelid = c.oid
             WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
               AND a.attnum > 0 AND NOT a.attisdropped
               AND c.relname = ANY(%s)
             ORDER BY c.relname, a.attnum""", [sorted(read_sql.BUSINESS_TABLES)])
        columns = {}
        for table, column in cr.fetchall():
            columns.setdefault(table, []).append(column)
        with_company = {table for table, names in columns.items() if 'company_id' in names}
        scoped = []

        def shadow(table, where):
            shown = SQL(', ').join(SQL.identifier(column) for column in columns[table]
                                   if not _hidden_column(column))
            cr.execute(SQL('CREATE TEMPORARY VIEW %s WITH (security_barrier) AS '
                           'SELECT %s FROM public.%s %s',
                           SQL.identifier(table), shown, SQL.identifier(table), where))
            scoped.append(table)

        for table in sorted(with_company):
            if table in SHARED_WHEN_NULL:
                shadow(table, SQL('WHERE company_id IS NULL OR company_id IN %s', ids))
            else:
                shadow(table, SQL('WHERE company_id IN %s', ids))
        for table, (column, parent) in sorted(SCOPED_THROUGH.items()):
            if table in columns and table not in with_company and parent in scoped:
                # The parent, named unqualified, is its view: already scoped.
                shadow(table, SQL('WHERE %s IN (SELECT id FROM %s)',
                                  SQL.identifier(column), SQL.identifier(parent)))
        # No company of their own: every row, still only the shown columns.
        for table in sorted(set(columns) - set(scoped)):
            shadow(table, SQL(''))
        # Fail closed: every business table there is must now resolve to its view.
        cr.execute("""
            SELECT name FROM unnest(%s::text[]) AS name
             WHERE to_regclass(name) IS NULL
                OR to_regclass(name)::oid NOT IN (
                       SELECT oid FROM pg_class
                        WHERE relnamespace = pg_my_temp_schema() AND relkind = 'v')""",
                   [sorted(columns)])
        unscoped = [name for name, in cr.fetchall()]
        if unscoped:
            _logger.error('askariane_connect: company scope not in force for %s', unscoped)
            raise ReadError('error', '')
        return scoped

    @api.model
    def _take_read_slot(self, cr):
        """One read at a time, READS_PER_MINUTE a minute, in this database
        (module docstring). The lock is held until ``cr`` rolls back."""
        cr.execute('SELECT pg_try_advisory_xact_lock(%s)', [READ_LOCK_KEY])
        if not cr.fetchone()[0]:
            raise ReadError('busy', 'another read is running')
        # clock_timestamp(), not now(): now() is when the transaction began.
        cr.execute("""
            SELECT count(*) FROM askariane_connect_read_log
             WHERE outcome != 'busy'
               AND at > (clock_timestamp() AT TIME ZONE 'UTC') - interval '60 seconds'""")
        if cr.fetchone()[0] >= READS_PER_MINUTE:
            raise ReadError('busy', f'more than {READS_PER_MINUTE} reads in the last minute')

    # ------------------------------------------------------------- step 7

    @api.model
    def _run(self, sql, max_rows, company_ids):
        """(reply dict, row count, ms). A fresh cursor, timeouts, the read
        slot, the company scope views, then READ ONLY; at most max_rows + 1
        rows made and fetched, always rolled back."""
        cr = self.env.registry.cursor()
        started = time.monotonic()
        try:
            cr.execute('SET LOCAL statement_timeout = %s', [f'{int(STATEMENT_TIMEOUT_MS)}ms'])
            cr.execute('SET LOCAL idle_in_transaction_session_timeout = %s', [f'{int(IDLE_TIMEOUT_MS)}ms'])
            self._take_read_slot(cr)
            self._scope_to_companies(cr, company_ids)
            cr.execute('SET TRANSACTION READ ONLY')
            columns, rows = self._fetch(cr, sql, max_rows)
        finally:
            try:
                cr.rollback()
            finally:
                cr.close()
        ms = int((time.monotonic() - started) * 1000)
        truncated = len(rows) > max_rows
        rows = rows[:max_rows]
        reply = {
            'columns': columns,
            'rows': [[_json_value(value) for value in row] for row in rows],
            'truncated': truncated,
            'ms': ms,
        }
        return reply, len(rows), ms

    @api.model
    def _fetch(self, cr, sql, max_rows):
        """(column names, rows) of the wrapped statement, through a named
        (server-side) cursor on the read transaction's own connection: the
        rows come over in one FETCH of max_rows + 1, never the whole result."""
        # An Odoo test cursor wraps the real one; a request's cursor is the real one.
        connection = getattr(cr, '_cnx', None) or cr._cursor._cnx
        named = connection.cursor(f'askariane_read_{uuid.uuid4().hex}')
        try:
            # No parameters, so psycopg2 leaves a '%' in the checked SQL alone.
            named.execute(_wrapped(sql, max_rows))
            rows = named.fetchmany(max_rows + 1)
            columns = [desc[0] for desc in named.description or ()]
        except psycopg2.Error as error:
            if error.pgcode == errorcodes.QUERY_CANCELED:
                raise ReadError('timeout', 'the query ran longer than the time limit')
            message = getattr(error.diag, 'message_primary', None) or 'the query failed'
            raise ReadError('query_error', message.splitlines()[0][:200])
        finally:
            try:
                named.close()
            except psycopg2.Error:
                pass    # the transaction failed; the rollback closes the cursor
        return columns, rows

    # ------------------------------------------------------------- the log

    @api.model
    def _log(self, sql_hash, outcome, rows, ms):
        """One read-log row on its own committed cursor. Never raises."""
        try:
            with self.env.registry.cursor() as cr:
                api.Environment(cr, SUPERUSER_ID, {})['askariane.connect.read.log'].create({
                    'sql_sha256': sql_hash or False, 'outcome': outcome, 'rows': rows, 'ms': ms})
        except Exception:
            _logger.exception('askariane_connect: read log row not written')
