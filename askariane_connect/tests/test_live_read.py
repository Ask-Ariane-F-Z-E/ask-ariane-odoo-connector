"""Live reads (contract T-064): POST /askariane/read over real HTTP, and the
platform read key taken from the ack and snapshot replies.

Every refusal test also checks that nothing happened (no nonce stored, no
read logged, no record changed, as the case may be) and has a positive
control: the neighbouring good request answers 200."""
import base64
import datetime
import decimal
import json
import secrets
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from odoo import Command, sql_db
from odoo.tests import HttpCase, TransactionCase, tagged

from ..models import connect_service as svc
from ..models import live_read, read_sql, wire
from .common import ORIGIN, BASE_URL, ConnectMixin, ack_answer, params, recorded, verify

READ_URL = '/askariane/read'
PLATFORM_KEY_ID = 'r1'
GOOD_SQL = ('SELECT count(id) AS n FROM res_partner '
            'WHERE company_id IS NULL OR company_id IS NOT NULL')
# Allowed by the checker, and slow: about 21 million rows to count (0.7 s
# on a laptop without a timeout, so 14 times the 50 ms limit the test sets).
HEAVY_SQL = ('SELECT count(a.id) AS n FROM res_partner a CROSS JOIN res_partner b '
             'CROSS JOIN res_partner c CROSS JOIN res_currency d CROSS JOIN res_currency e '
             'WHERE a.company_id IS NULL OR a.company_id IS NOT NULL')
# Fails on any row it reaches: a 429 for it proves the query never ran.
DIV0_SQL = ('SELECT count(id) / 0 AS n FROM res_partner '
            'WHERE company_id IS NULL OR company_id IS NOT NULL')


def new_platform_key():
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw)
    return private, base64.b64encode(public_raw).decode()


class LiveReadMixin(ConnectMixin):

    def setup_live(self, company_ids=None):
        """Connected, every company approved, the platform read key held."""
        every = self.env['res.company'].sudo().with_context(active_test=False).search([]).ids
        self.conn_private = self.store_connection(company_ids=company_ids or every)
        self.platform_private, self.platform_public = new_platform_key()
        self.env['askariane.connect']._store_connection({
            svc.P_READ_KEY_ID: PLATFORM_KEY_ID, svc.P_READ_PUBLIC_KEY: self.platform_public})

    def body_of(self, sql=GOOD_SQL, max_rows=50):
        return json.dumps({'sql': sql, 'max_rows': max_rows}).encode()

    def headers_for(self, body, ts=None, nonce=None, generation=1, key_id='k_abc123',
                    read_key_id=PLATFORM_KEY_ID, private=None, origin=ORIGIN, signed_body=None):
        ts = int(time.time()) if ts is None else ts
        nonce = nonce or secrets.token_urlsafe(24)
        message = wire.read_signed_string(read_key_id, key_id, generation, origin, ts, nonce,
                                          body if signed_body is None else signed_body)
        signature = (private or self.platform_private).sign(message.encode())
        return {
            'Content-Type': 'application/json',
            'X-Ariane-Read-Key': read_key_id,
            'X-Ariane-Key-Id': key_id,
            'X-Ariane-Generation': str(generation),
            'X-Ariane-Ts': str(ts),
            'X-Ariane-Nonce': nonce,
            'X-Ariane-Sig': base64.b64encode(signature).decode(),
        }

    def post(self, body=None, headers=None, **sign):
        body = self.body_of() if body is None else body
        headers = headers or self.headers_for(body, **sign)
        return self.url_open(READ_URL, data=body, headers=headers, allow_redirects=False, timeout=30)

    def error_of(self, response):
        return response.json().get('error')

    def nonces(self):
        self.env.invalidate_all()
        self.env.cr.execute('SELECT count(*) FROM askariane_connect_read_nonce')
        return self.env.cr.fetchone()[0]

    def log_outcomes(self):
        self.env.invalidate_all()
        return self.env['askariane.connect.read.log'].sudo().search([], order='id').mapped('outcome')


@tagged('post_install', '-at_install')
class TestLiveReadHttp(LiveReadMixin, HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._setup_connect()

    def setUp(self):
        super().setUp()
        # HttpCase sets web.base.url to its own http address; the pin needs https.
        self.env['ir.config_parameter'].sudo().set_param('web.base.url', BASE_URL)
        self.setup_live()

    # ------------------------------------------------------------ success

    def test_good_request_returns_rows_and_a_reply_signature_that_verifies(self):
        body = self.body_of()
        headers = self.headers_for(body)
        response = self.post(body, headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers['Content-Type'], 'application/json')
        self.assertNotIn('Set-Cookie', response.headers, 'no session is saved')
        reply = response.json()
        self.assertEqual(set(reply), {'columns', 'rows', 'truncated', 'ms'})
        self.env.cr.execute('SELECT count(id) FROM res_partner')
        self.assertEqual(reply['columns'], ['n'])
        self.assertEqual(reply['rows'], [[self.env.cr.fetchone()[0]]])
        self.assertIs(reply['truncated'], False)
        self.assertIsInstance(reply['ms'], int)
        # The reply is signed with this Odoo's connection key, over these bytes and this nonce.
        public = wire.public_key_of(self.conn_private)
        signature = base64.b64decode(response.headers['X-Ariane-Reply-Sig'], validate=True)
        message = wire.read_reply_string(headers['X-Ariane-Nonce'], response.content)
        verify(public, wire.b64u(signature), message)
        with self.assertRaises(Exception):
            verify(public, wire.b64u(signature),
                   wire.read_reply_string(headers['X-Ariane-Nonce'], response.content + b' '))
        with self.assertRaises(Exception):
            verify(public, wire.b64u(signature), wire.read_reply_string('other' * 5, response.content))
        # One log row: hash, rows, outcome. Never the SQL or a value.
        logs = self.env['askariane.connect.read.log'].sudo().search([])
        self.assertEqual(logs.mapped('outcome'), ['ok'])
        self.assertEqual(logs.sql_sha256, wire.sha256_hex(GOOD_SQL))
        self.assertEqual(logs.rows, 1)
        self.env.cr.execute('SELECT * FROM askariane_connect_read_log')
        cells = [str(cell) for cell in self.env.cr.fetchone()]
        self.assertFalse([cell for cell in cells if 'res_partner' in cell])
        self.assertEqual(self.nonces(), 1)

    def test_values_are_json_safe(self):
        sql = ("SELECT round(1.5::numeric, 2) AS d, now()::date AS day, name FROM res_partner "
               "WHERE company_id IS NULL OR company_id IS NOT NULL ORDER BY id LIMIT 1")
        response = self.post(self.body_of(sql))
        self.assertEqual(response.status_code, 200, response.text)
        reply = response.json()
        self.assertEqual(reply['columns'], ['d', 'day', 'name'])
        # Odoo's own cursors read NUMERIC as float (odoo/sql_db.py), so a
        # numeric arrives as a JSON number; a Decimal from anywhere else is text.
        self.assertEqual(reply['rows'][0][0], 1.5)
        self.assertRegex(reply['rows'][0][1], r'^\d{4}-\d{2}-\d{2}$')
        self.assertEqual(live_read._json_value(decimal.Decimal('1.50')), '1.50')
        self.assertEqual(live_read._json_value(datetime.datetime(2026, 11, 26, 9, 0)), '2026-11-26T09:00:00')
        self.assertEqual(live_read._json_value(float('nan')), 'nan')
        self.assertEqual(live_read._json_value({'en_US': 'Desk'}), {'en_US': 'Desk'})
        self.assertEqual(live_read._json_value(memoryview(bytes([1]))), '01')

    # ---------------------------------------------------------- signature

    def test_bad_signature_is_refused_and_nothing_is_written(self):
        other_private, _ = new_platform_key()
        body = self.body_of()
        cases = {
            'other key': self.headers_for(body, private=other_private),
            'body changed after signing': self.headers_for(body, signed_body=self.body_of(max_rows=49)),
            'other origin signed': self.headers_for(body, origin='https://evil.example.com'),
        }
        garbage = self.headers_for(body)
        garbage['X-Ariane-Sig'] = 'A' * 88
        cases['garbage signature'] = garbage
        for name, headers in cases.items():
            with self.subTest(name):
                response = self.post(body, headers)
                self.assertEqual(response.status_code, 401, name)
                self.assertEqual(self.error_of(response), 'bad_signature')
                self.assertNotIn('X-Ariane-Reply-Sig', response.headers)
        self.assertEqual(self.nonces(), 0, 'no nonce stored before the signature passes')
        self.assertEqual(self.log_outcomes(), [], 'nothing logged before the signature passes')
        # Positive control: the same body, properly signed.
        self.assertEqual(self.post(body).status_code, 200)

    def test_stale_timestamp_is_refused(self):
        now = int(time.time())
        for ts in (now - 301, now + 301):
            response = self.post(ts=ts)
            self.assertEqual(response.status_code, 401)
            self.assertEqual(self.error_of(response), 'stale')
        self.assertEqual(self.nonces(), 0)
        self.assertEqual(self.log_outcomes(), [])
        # Positive control: inside the window.
        self.assertEqual(self.post(ts=now - 200).status_code, 200)

    def test_replay_is_refused(self):
        body = self.body_of()
        headers = self.headers_for(body)
        self.assertEqual(self.post(body, headers).status_code, 200)
        again = self.post(body, headers)
        self.assertEqual(again.status_code, 409)
        self.assertEqual(self.error_of(again), 'replay')
        self.assertNotIn('rows', again.json())
        self.assertEqual(self.log_outcomes(), ['ok', 'replay'])
        # Positive control: a new nonce for the same body.
        self.assertEqual(self.post(body).status_code, 200)

    def test_wrong_generation_or_key_id_is_refused(self):
        response = self.post(generation=2)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.error_of(response), 'wrong_generation')
        response = self.post(key_id='k_other')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.error_of(response), 'not_connected')
        self.assertEqual(self.nonces(), 0)
        self.assertEqual(self.log_outcomes(), [])
        # Positive control: after a rotation to generation 2, generation 2 is the good one.
        self.env['askariane.connect']._store_connection({svc.P_GENERATION: '2'})
        self.assertEqual(self.post(generation=2).status_code, 200)
        self.assertEqual(self.post(generation=1).status_code, 403)

    def test_no_read_key_is_refused(self):
        self.assertEqual(self.error_of(self.post(read_key_id='r2')), 'no_read_key')
        self.env['askariane.connect']._store_connection({svc.P_READ_KEY_ID: False,
                                                         svc.P_READ_PUBLIC_KEY: False})
        response = self.post()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.error_of(response), 'no_read_key')
        self.assertEqual(self.nonces(), 0)
        # Positive control: the key back.
        self.env['askariane.connect']._store_connection({
            svc.P_READ_KEY_ID: PLATFORM_KEY_ID, svc.P_READ_PUBLIC_KEY: self.platform_public})
        self.assertEqual(self.post().status_code, 200)

    def test_not_connected_or_moved_is_refused(self):
        self.env['ir.config_parameter'].sudo().set_param('web.base.url', 'https://copy.example.com')
        response = self.post()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.error_of(response), 'not_connected')
        self.env['ir.config_parameter'].sudo().set_param('web.base.url', BASE_URL)
        self.assertEqual(self.post().status_code, 200)       # positive control
        self.env['askariane.connect']._wipe_connection()
        response = self.post()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.error_of(response), 'not_connected')
        self.assertEqual(self.log_outcomes(), ['ok'])

    def test_bad_request(self):
        body = self.body_of()
        headers = self.headers_for(body)
        del headers['X-Ariane-Nonce']
        self.assertEqual(self.error_of(self.post(body, headers)), 'bad_request')
        big = json.dumps({'sql': GOOD_SQL + ' ' * wire.READ_MAX_BODY, 'max_rows': 5}).encode()
        response = self.post(big)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.nonces(), 0)
        for bad in (b'not json', json.dumps({'sql': GOOD_SQL, 'max_rows': 51}).encode(),
                    json.dumps({'sql': GOOD_SQL, 'max_rows': 0}).encode(),
                    json.dumps({'sql': GOOD_SQL, 'max_rows': True}).encode(),
                    json.dumps({'sql': 5}).encode(),
                    json.dumps({'sql': GOOD_SQL, 'extra': 1}).encode()):
            response = self.post(bad)
            self.assertEqual(response.status_code, 400, bad)
            self.assertEqual(self.error_of(response), 'bad_request')
        # Positive control: max_rows may be left out (50).
        self.assertEqual(self.post(json.dumps({'sql': GOOD_SQL}).encode()).status_code, 200)


    # ------------------------------------------------------------ checker

    def test_checker_refuses_and_an_allowed_select_returns_rows(self):
        refused = {
            'credential table': 'SELECT key FROM ir_config_parameter WHERE company_id = 1',
            'table not on the list': 'SELECT acc_number FROM res_partner_bank WHERE company_id = 1',
            'HR table': 'SELECT name FROM hr_employee WHERE company_id = 1',
            'pay table': 'SELECT amount FROM account_payment WHERE company_id = 1',
            'select star': 'SELECT * FROM res_partner WHERE company_id = 1',
            'secret column': 'SELECT password FROM res_users WHERE company_id = 1',
            'no company_id': 'SELECT name FROM res_partner',
            'sleep': 'SELECT pg_sleep(20) FROM res_partner WHERE company_id = 1',
            'two statements': 'SELECT id FROM res_partner WHERE company_id = 1; SELECT 1',
            'schema': 'SELECT id FROM public.res_partner WHERE company_id = 1',
            'comment': 'SELECT id FROM res_partner WHERE company_id = 1 -- x',
        }
        for name, sql in refused.items():
            with self.subTest(name):
                response = self.post(self.body_of(sql))
                self.assertEqual(response.status_code, 403, name)
                self.assertEqual(self.error_of(response), 'not_allowed')
                self.assertTrue(response.json().get('detail'))
                self.assertNotIn('rows', response.json())
        self.assertEqual(set(self.log_outcomes()), {'not_allowed'})
        # Positive control: an allowed SELECT returns rows.
        response = self.post(self.body_of(
            'SELECT id, name FROM res_partner WHERE company_id IS NULL OR company_id IS NOT NULL'))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['rows'])

    def test_write_is_refused_and_no_record_changes(self):
        partner = self.env['res.partner'].create({'name': 'Live Read Unchanged'})
        self.env.flush_all()
        writes = [
            f"UPDATE res_partner SET name = 'pwned' WHERE id = {partner.id} AND company_id IS NULL",
            f"WITH x AS (UPDATE res_partner SET name = 'pwned' WHERE id = {partner.id} RETURNING id) "
            "SELECT id FROM x WHERE company_id IS NULL",
            f"SELECT id FROM res_partner WHERE company_id IS NULL; UPDATE res_partner SET name = 'pwned'",
        ]
        for sql in writes:
            response = self.post(self.body_of(sql))
            self.assertEqual(response.status_code, 403, sql)
            self.assertEqual(self.error_of(response), 'not_allowed')
        # With the checker out of the way: an UPDATE cannot stand inside the
        # LIMIT wrapper (a syntax error), and a write that can -- nextval in
        # a SELECT -- is refused by the READ ONLY transaction itself.
        with patch.object(read_sql, 'check', lambda sql: (sql, None)):
            response = self.post(self.body_of(writes[0]))
            self.assertEqual(response.status_code, 422)
            self.assertEqual(self.error_of(response), 'query_error')
            response = self.post(self.body_of(
                "SELECT nextval('res_partner_id_seq') AS n FROM res_partner WHERE company_id IS NULL"))
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.error_of(response), 'query_error')
        self.assertIn('read-only', response.json()['detail'])
        self.env.invalidate_all()
        self.env.cr.execute('SELECT name FROM res_partner WHERE id = %s', [partner.id])
        self.assertEqual(self.env.cr.fetchone()[0], 'Live Read Unchanged')
        # Positive control: the partner is readable.
        response = self.post(self.body_of(
            f'SELECT name FROM res_partner WHERE id = {partner.id} AND company_id IS NULL'))
        self.assertEqual(response.json()['rows'], [['Live Read Unchanged']])

    # ------------------------------------------------------ timeout and cap

    def test_timeout(self):
        with patch.object(live_read, 'STATEMENT_TIMEOUT_MS', 50):
            started = time.monotonic()
            response = self.post(self.body_of(HEAVY_SQL))
            took = time.monotonic() - started
            self.assertEqual(response.status_code, 408, response.text)
            self.assertEqual(self.error_of(response), 'timeout')
            self.assertLess(took, 8, 'the query was cut short')
            # Positive control: a light query under the same limit answers.
            self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.log_outcomes(), ['timeout', 'ok'])

    def test_row_cap_truncates(self):
        sql = 'SELECT id FROM res_partner WHERE company_id IS NULL OR company_id IS NOT NULL ORDER BY id'
        self.env.cr.execute('SELECT count(id) FROM res_partner')
        self.assertGreater(self.env.cr.fetchone()[0], 2, 'more rows exist than the cap')
        reply = self.post(self.body_of(sql, max_rows=2)).json()
        self.assertEqual(len(reply['rows']), 2)
        self.assertIs(reply['truncated'], True)
        logs = self.env['askariane.connect.read.log'].sudo().search([], limit=1)
        self.assertEqual(logs.rows, 2)
        # Positive control: exactly as many rows as asked is not truncated.
        reply = self.post(self.body_of(sql + ' LIMIT 2', max_rows=2)).json()
        self.assertEqual(len(reply['rows']), 2)
        self.assertIs(reply['truncated'], False)

    def test_a_cross_join_is_cut_inside_postgres(self):
        """S1/S3: the read is capped in Postgres (LIMIT max_rows + 1), not
        after Odoo has taken the whole result. A 3-way cross join of
        res_partner is millions of rows; it must answer 51 rows at once."""
        self.env['res.partner'].create([{'name': f'Cross Join {i}'} for i in range(250)])
        self.env.flush_all()
        self.env.cr.execute('SELECT count(id) FROM res_partner')
        partners = self.env.cr.fetchone()[0]
        self.assertGreater(partners ** 3, 10 ** 7, 'the product is large')
        sql = ('SELECT a.id FROM res_partner a CROSS JOIN res_partner b CROSS JOIN res_partner c '
               'WHERE a.company_id IS NULL OR a.company_id IS NOT NULL')
        with patch.object(live_read, 'STATEMENT_TIMEOUT_MS', 3000):
            started = time.monotonic()
            response = self.post(self.body_of(sql))
            took = time.monotonic() - started
        self.assertEqual(response.status_code, 200, response.text)
        reply = response.json()
        self.assertEqual(len(reply['rows']), 50)
        self.assertIs(reply['truncated'], True)
        self.assertLess(took, 2.5, 'answered without making the product')
        # Inside Postgres: the plan's top node is the LIMIT, and the join
        # under it stopped at max_rows + 1 rows.
        self.env.cr.execute('EXPLAIN (ANALYZE, FORMAT JSON) ' + live_read._wrapped(sql, 50))
        plan = self.env.cr.fetchone()[0][0]['Plan']
        self.assertEqual(plan['Node Type'], 'Limit')
        self.assertLessEqual(plan['Plans'][0]['Actual Rows'], 51)
        # Positive control: the same SQL without the wrapper does make the product.
        self.env.cr.execute('ANALYZE res_partner')
        self.env.cr.execute('EXPLAIN (FORMAT JSON) ' + sql)
        self.assertGreater(self.env.cr.fetchone()[0][0]['Plan']['Plan Rows'], 10 ** 7)

    # ------------------------------------------------------------ rate limit

    def test_the_31st_read_in_a_minute_is_busy(self):
        for i in range(live_read.READS_PER_MINUTE):
            self.assertEqual(self.post().status_code, 200, f'read {i + 1}')
        # DIV0 fails on any row: 429, not 422, so it never ran.
        response = self.post(self.body_of(DIV0_SQL))
        self.assertEqual(response.status_code, 429, response.text)
        self.assertEqual(self.error_of(response), 'busy')
        self.assertNotIn('rows', response.json())
        self.assertEqual(self.post().status_code, 429, 'a busy refusal does not free a slot')
        # Positive control: once the minute has gone by, reads answer again.
        self.env.cr.execute("UPDATE askariane_connect_read_log SET at = at - interval '61 seconds'")
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.log_outcomes(),
                         ['ok'] * live_read.READS_PER_MINUTE + ['busy', 'busy', 'ok'])

    def test_a_second_read_in_flight_is_busy(self):
        """Another session holds the read lock (a read in flight): this read
        is refused at once, and never runs."""
        other = sql_db.db_connect(self.env.cr.dbname).cursor()
        try:
            other.execute('SELECT pg_advisory_xact_lock(%s)', [live_read.READ_LOCK_KEY])
            started = time.monotonic()
            response = self.post(self.body_of(DIV0_SQL))
            self.assertLess(time.monotonic() - started, 5, 'refused, not queued')
            self.assertEqual(response.status_code, 429, response.text)
            self.assertEqual(self.error_of(response), 'busy')
            self.assertNotIn('rows', response.json())
        finally:
            other.rollback()
            other.close()
        # Positive control: the lock released, the next read answers.
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.log_outcomes(), ['busy', 'ok'])


# A value put in a credential-named column the test adds to res_partner.
B1_MARKER = 'aa-b1-marker-7f3c9d'


@tagged('post_install', '-at_install')
class TestLiveReadWholeRow(LiveReadMixin, HttpCase):
    """Review B1 of T-064: `alias.function` is attribute notation, a function
    call on the whole row (u.to_json is to_json(u)). The checker refuses it;
    and the views hold without the checker, because no view has a credential
    column for a whole row to carry."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._setup_connect()

    def setUp(self):
        super().setUp()
        self.env['ir.config_parameter'].sudo().set_param('web.base.url', BASE_URL)
        self.setup_live()

    def test_whole_row_spellings_are_refused(self):
        refused = [
            'SELECT u.to_json FROM res_users u WHERE u.company_id IS NOT NULL',
            'SELECT p.concat FROM res_partner p WHERE p.company_id IS NULL',
            'SELECT u.to_jsonb FROM res_users u WHERE u.company_id IS NOT NULL',
            'SELECT u.record_out FROM res_users u WHERE u.company_id IS NOT NULL',
            'SELECT u.quote_literal FROM res_users u WHERE u.company_id IS NOT NULL',
            'SELECT u.hstore FROM res_users u WHERE u.company_id IS NOT NULL',
            'SELECT res_users.to_json FROM res_users WHERE company_id IS NOT NULL',
            'SELECT length(u.to_json::text) AS n FROM res_users u WHERE u.company_id IS NOT NULL',
            'SELECT concat(u) FROM res_users u WHERE u.company_id IS NOT NULL',
            "SELECT format('%s', u) FROM res_users u WHERE u.company_id IS NOT NULL",
            'SELECT count(u.*) FROM res_users u WHERE u.company_id IS NOT NULL',
        ]
        for sql in refused:
            with self.subTest(sql):
                response = self.post(self.body_of(sql))
                self.assertEqual(response.status_code, 403, response.text)
                self.assertEqual(self.error_of(response), 'not_allowed')
                self.assertNotIn('rows', response.json())
        self.assertEqual(set(self.log_outcomes()), {'not_allowed'})
        # Positive controls: a named column of each table reads.
        rows = self.post(self.body_of(
            f'SELECT u.login FROM res_users u WHERE u.id = {self.admin1.id} '
            'AND u.company_id IS NOT NULL')).json()['rows']
        self.assertEqual(rows, [['aac_admin1']])
        rows = self.post(self.body_of(
            f'SELECT p.name FROM res_partner p WHERE p.id = {self.admin1.partner_id.id} '
            'AND (p.company_id IS NULL OR p.company_id IS NOT NULL)')).json()['rows']
        self.assertEqual(rows, [[self.admin1.partner_id.name]])

    def test_the_views_carry_no_secret_column_without_the_checker(self):
        partner = self.admin1.partner_id
        # A credential-named custom column (as a module or Studio can add),
        # holding a value; and a real password hash on res_users.
        self.env.cr.execute('ALTER TABLE res_partner ADD COLUMN x_aa_api_token varchar')
        self.env.cr.execute('UPDATE res_partner SET x_aa_api_token = %s WHERE id = %s',
                            [B1_MARKER, partner.id])
        self.admin1.password = 'B1-pass-Thaker-1'
        self.env.flush_all()
        self.env.cr.execute('SELECT password FROM res_users WHERE id = %s', [self.admin1.id])
        password_hash = self.env.cr.fetchone()[0]
        self.assertTrue(password_hash, 'the table holds a password hash')
        self.env.cr.execute("""SELECT attname FROM pg_attribute
                                WHERE attrelid = 'public.res_users'::regclass AND attnum > 0""")
        self.assertIn('password', [name for name, in self.env.cr.fetchall()])
        with patch.object(read_sql, 'check', lambda sql: (sql, None)):
            as_json = self.post(self.body_of(
                f'SELECT u.to_json FROM res_users u WHERE u.id = {self.admin1.id}'))
            as_text = self.post(self.body_of(
                f'SELECT p.concat FROM res_partner p WHERE p.id = {partner.id}'))
            bare_row = self.post(self.body_of(
                f'SELECT u FROM res_users u WHERE u.id = {self.admin1.id}'))
            named = self.post(self.body_of(
                f'SELECT u.password FROM res_users u WHERE u.id = {self.admin1.id}'))
        self.assertEqual(as_json.status_code, 200, as_json.text)
        row = as_json.json()['rows'][0][0]
        self.assertEqual(row['login'], 'aac_admin1', 'positive control: the row came back')
        self.assertNotIn('password', row)
        self.assertEqual([key for key in row if live_read._hidden_column(key)], [])
        self.assertNotIn(password_hash, as_json.text)
        self.assertEqual(as_text.status_code, 200, as_text.text)
        self.assertIn(partner.name, as_text.json()['rows'][0][0], 'positive control')
        self.assertNotIn(B1_MARKER, as_text.text)
        self.assertEqual(bare_row.status_code, 200, bare_row.text)
        self.assertIn('aac_admin1', bare_row.text, 'positive control')
        self.assertNotIn(password_hash, bare_row.text)
        self.assertEqual(named.status_code, 422, named.text)
        self.assertNotIn(password_hash, named.text)


@tagged('post_install', '-at_install')
class TestReadKeyFromReplies(LiveReadMixin, TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._setup_connect()

    def _read_params(self):
        stored = params(self.env)
        return stored.get(svc.P_READ_KEY_ID), stored.get(svc.P_READ_PUBLIC_KEY)

    def test_ack_reply_stores_the_read_key(self):
        _, public = new_platform_key()
        enrolment, query = self.start(self.admin1)
        enrolment = self.exchange(enrolment, query)
        answer = ack_answer(enrolment, read_key={'key_id': 'r1', 'public_key': public})
        with recorded({'ack': [(200, answer)]}):
            self.assertTrue(enrolment.with_user(self.admin1).action_confirm())
        self.assertEqual(self._read_params(), ('r1', public))

    def test_snapshot_reply_stores_and_replaces_the_read_key(self):
        self.store_connection()
        self.assertEqual(self._read_params(), (None, None))
        _, first = new_platform_key()
        with recorded({'snapshot': [(200, {'accepted': True,
                                           'read_key': {'key_id': 'r1', 'public_key': first}})]}):
            self.assertEqual(self.env['askariane.connect']._push_snapshot(), 200)
        self.assertEqual(self._read_params(), ('r1', first))
        # Malformed or missing: the key held stays.
        for read_key in ({'key_id': 'r2', 'public_key': 'short'}, {'key_id': 'bad id!', 'public_key': first},
                         'not an object', None):
            answer = {'accepted': True}
            if read_key is not None:
                answer['read_key'] = read_key
            with recorded({'snapshot': [(200, answer)]}):
                self.env['askariane.connect']._push_snapshot()
            self.assertEqual(self._read_params(), ('r1', first))
        # A refused snapshot stores nothing.
        _, second = new_platform_key()
        with recorded({'snapshot': [(400, {'error': 'schema_invalid',
                                           'read_key': {'key_id': 'r2', 'public_key': second}})]}):
            self.env['askariane.connect']._push_snapshot()
        self.assertEqual(self._read_params(), ('r1', first))
        # Rotated platform key (url-safe spelling accepted too).
        url_safe = wire.b64u(base64.b64decode(second))
        with recorded({'snapshot': [(200, {'accepted': True,
                                           'read_key': {'key_id': 'r2', 'public_key': url_safe}})]}):
            self.env['askariane.connect']._push_snapshot()
        self.assertEqual(self._read_params(), ('r2', url_safe))

    def test_disconnect_wipes_the_read_key(self):
        self.setup_live()
        with recorded({'disconnect': [(200, {'revoked': True})]}):
            self.env['askariane.connect'].with_user(self.admin1)._disconnect()
        self.assertEqual(self._read_params(), (None, None))


# A name that exists only in the second company's records, so a value from
# that company is easy to spot in any reply or error message.
SECRET = 'Scope Secret Thaker'


@tagged('post_install', '-at_install')
class TestLiveReadCompanyScope(LiveReadMixin, HttpCase):
    """Only company A is approved; company B holds its own partner, product,
    sale order and journal entry. Every read must see A's rows (and shared
    rows) and none of B's, whatever the SQL asks for."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for model in ('sale.order', 'account.move'):
            if model not in cls.env:
                raise unittest.SkipTest(f'{model} is not installed')
        cls._setup_connect()
        cls.company_b = cls.env['res.company'].create({'name': 'Scope Other Company'})
        env_a = cls.env(context=dict(cls.env.context, allowed_company_ids=[cls.company_a.id]))
        env_b = cls.env(context=dict(cls.env.context, allowed_company_ids=[cls.company_b.id]))
        cls.shared_partner = cls.env['res.partner'].create({'name': 'Scope Shared Partner'})
        cls.partner_b = env_b['res.partner'].create({'name': SECRET, 'company_id': cls.company_b.id})
        cls.product_b = env_b['product.template'].create(
            {'name': SECRET + ' Product', 'company_id': cls.company_b.id, 'list_price': 7})
        cls.product_a = env_a['product.template'].create({'name': 'Scope Product A', 'list_price': 5})
        cls.order_a = env_a['sale.order'].create({
            'partner_id': cls.shared_partner.id, 'company_id': cls.company_a.id,
            'order_line': [Command.create({'product_id': cls.product_a.product_variant_id.id,
                                           'product_uom_qty': 1})]})
        cls.order_b = env_b['sale.order'].create({
            'partner_id': cls.partner_b.id, 'company_id': cls.company_b.id,
            'client_order_ref': SECRET,
            'order_line': [Command.create({'product_id': cls.product_b.product_variant_id.id,
                                           'product_uom_qty': 3}),
                           Command.create({'product_id': cls.product_b.product_variant_id.id,
                                           'product_uom_qty': 4})]})
        journal_b = env_b['account.journal'].create(
            {'name': 'Scope Misc', 'code': 'SCMS', 'type': 'general', 'company_id': cls.company_b.id})
        accounts = env_b['account.account'].create([
            {'name': 'Scope Asset', 'code': '999001', 'account_type': 'asset_current',
             'company_ids': [Command.set([cls.company_b.id])]},
            {'name': 'Scope Income', 'code': '999002', 'account_type': 'income',
             'company_ids': [Command.set([cls.company_b.id])]},
        ])
        cls.move_b = env_b['account.move'].create({
            'journal_id': journal_b.id, 'company_id': cls.company_b.id, 'move_type': 'entry',
            'ref': SECRET,
            'line_ids': [Command.create({'account_id': accounts[0].id, 'debit': 100, 'credit': 0,
                                         'partner_id': cls.partner_b.id}),
                         Command.create({'account_id': accounts[1].id, 'debit': 0, 'credit': 100,
                                         'partner_id': cls.partner_b.id})]})

    def setUp(self):
        super().setUp()
        self.env['ir.config_parameter'].sudo().set_param('web.base.url', BASE_URL)
        self.setup_live(company_ids=[self.company_a.id])
        self.env.flush_all()

    # ------------------------------------------------------------ helpers

    def db_count(self, sql, args=()):
        """The true answer, straight from the tables (no live read)."""
        self.env.flush_all()
        self.env.cr.execute(sql, args)
        return self.env.cr.fetchone()[0]

    def read(self, sql):
        response = self.post(self.body_of(sql))
        self.assertEqual(response.status_code, 200, f'{sql}\n{response.text}')
        return response.json()['rows']

    def read_one(self, sql):
        return self.read(sql)[0][0]

    def assert_no_secret(self, response):
        self.assertNotIn(SECRET, response.text, 'a value of the unapproved company came back')

    # -------------------------------------------------------------- counts

    def test_counts_see_only_the_approved_company(self):
        a, b = self.company_a.id, self.company_b.id
        for table in ('sale_order', 'sale_order_line', 'account_move', 'account_move_line',
                      'res_partner', 'product_template'):
            with self.subTest(table):
                in_b = self.db_count(f'SELECT count(id) FROM {table} WHERE company_id = %s', [b])
                self.assertGreater(in_b, 0, f'the test data puts rows of {table} in company B')
                if table in ('res_partner', 'product_template'):   # NULL = shared
                    expected = self.db_count(f'SELECT count(id) FROM {table} '
                                             'WHERE company_id = %s OR company_id IS NULL', [a])
                else:
                    expected = self.db_count(f'SELECT count(id) FROM {table} WHERE company_id = %s', [a])
                # Positive control: company A has rows here.
                self.assertGreater(expected, 0, table)
                got = self.read_one(f'SELECT count(id) FROM {table} '
                                    'WHERE company_id IS NULL OR company_id IS NOT NULL')
                self.assertEqual(got, expected, table)

    def test_variants_follow_their_template(self):
        """product_product has no company_id in Odoo 18. The checker still
        wants the word company_id, so the template is joined."""
        variant_a = self.product_a.product_variant_id.id
        variant_b = self.product_b.product_variant_id.id
        self.assertEqual(self.db_count('SELECT count(*) FROM product_product WHERE id IN %s',
                                       [(variant_a, variant_b)]), 2)
        rows = self.read('SELECT p.id, t.company_id FROM product_product p '
                         'JOIN product_template t ON t.id = p.product_tmpl_id '
                         f'WHERE p.id IN ({variant_a}, {variant_b})')
        self.assertEqual(rows, [[variant_a, None]])
        # The variant table read without its template in the join.
        self.assertEqual(self.read_one(
            f'SELECT count(p.id) FROM product_product p WHERE p.id = {variant_b} '
            'AND EXISTS (SELECT 1 FROM res_partner r WHERE r.company_id IS NULL)'), 0)
        # Positive control: A's variant read the same way.
        self.assertEqual(self.read_one(
            f'SELECT count(p.id) FROM product_product p WHERE p.id = {variant_a} '
            'AND EXISTS (SELECT 1 FROM res_partner r WHERE r.company_id IS NULL)'), 1)

    def test_filtering_on_the_other_company_returns_nothing(self):
        b = self.company_b.id
        for table in ('sale_order', 'sale_order_line', 'account_move', 'account_move_line',
                      'res_partner', 'product_template'):
            with self.subTest(table):
                self.assertGreater(self.db_count(
                    f'SELECT count(id) FROM {table} WHERE company_id = %s', [b]), 0)
                self.assertEqual(self.read_one(
                    f'SELECT count(id) FROM {table} WHERE company_id = {b}'), 0)
        response = self.post(self.body_of(
            f"SELECT name FROM res_partner WHERE name = '{SECRET}' AND company_id IS NOT NULL"))
        self.assertEqual(response.json()['rows'], [])
        self.assert_no_secret(response)
        response = self.post(self.body_of(
            f'SELECT client_order_ref FROM sale_order WHERE id = {self.order_b.id} '
            'AND company_id IS NOT NULL'))
        self.assertEqual(response.json()['rows'], [])
        self.assert_no_secret(response)
        # Positive control: the same shape finds company A's order.
        self.assertEqual(self.read_one(
            f'SELECT count(id) FROM sale_order WHERE id = {self.order_a.id} '
            f'AND company_id = {self.company_a.id}'), 1)

    def test_joins_see_only_the_approved_company(self):
        a = self.company_a.id
        expected = self.db_count('SELECT count(l.id) FROM sale_order_line l JOIN sale_order o '
                                 'ON o.id = l.order_id WHERE o.company_id = %s', [a])
        self.assertGreater(expected, 0)
        self.assertEqual(self.read_one(
            'SELECT count(l.id) FROM sale_order_line l JOIN sale_order o ON o.id = l.order_id '
            'WHERE o.company_id IS NOT NULL'), expected)
        # The line table on its own, keyed by B's order: nothing.
        self.assertEqual(self.read_one(
            f'SELECT count(l.id) FROM sale_order_line l WHERE l.order_id = {self.order_b.id} '
            'AND (l.company_id IS NULL OR l.company_id IS NOT NULL)'), 0)
        # Journal items joined to their partner: B's partner never shows.
        response = self.post(self.body_of(
            'SELECT p.name, sum(l.debit) AS d FROM account_move_line l '
            'JOIN res_partner p ON p.id = l.partner_id '
            'WHERE l.company_id IS NOT NULL GROUP BY p.name'))
        self.assertEqual(response.status_code, 200, response.text)
        self.assert_no_secret(response)
        # A LEFT JOIN from a shared table cannot pull B's order in.
        rows = self.read(
            'SELECT p.name, o.client_order_ref FROM res_partner p '
            'LEFT JOIN sale_order o ON o.partner_id = p.id '
            f'WHERE p.id = {self.shared_partner.id} AND p.company_id IS NULL ORDER BY o.id')
        self.assertEqual(rows, [['Scope Shared Partner', None]])

    def test_shared_partners_stay_visible(self):
        shared = self.db_count('SELECT count(id) FROM res_partner WHERE company_id IS NULL')
        self.assertGreater(shared, 0)
        self.assertEqual(self.read_one(
            'SELECT count(id) FROM res_partner WHERE company_id IS NULL'), shared)
        self.assertEqual(self.read(
            f'SELECT name FROM res_partner WHERE id = {self.shared_partner.id} '
            'AND company_id IS NULL'), [['Scope Shared Partner']])

    def test_an_error_message_carries_no_value_of_the_other_company(self):
        # name::int fails on any name that is not a number. Only B's partner
        # matches the id; its row must be gone before the cast runs.
        response = self.post(self.body_of(
            f'SELECT count(id) FROM res_partner WHERE id = {self.partner_b.id} '
            'AND name::int = 1 AND company_id IS NOT NULL'))
        self.assert_no_secret(response)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['rows'], [[0]])
        # Positive control: on a visible row the cast does fail, with its value.
        response = self.post(self.body_of(
            f'SELECT count(id) FROM res_partner WHERE id = {self.shared_partner.id} '
            'AND name::int = 1 AND company_id IS NULL'))
        self.assertEqual(response.status_code, 422)
        self.assertIn('Scope Shared Partner', response.json()['detail'])

    # --------------------------------------------------- the views' bypasses

    def test_schema_qualified_and_quoted_names_are_refused(self):
        refused = [
            'SELECT count(id) FROM public.sale_order WHERE company_id IS NOT NULL',
            'SELECT count(id) FROM pg_temp.sale_order WHERE company_id IS NOT NULL',
            'SELECT count(o.id) FROM sale_order o JOIN public.sale_order_line l '
            'ON l.order_id = o.id WHERE o.company_id IS NOT NULL',
            'SELECT count(o.id) FROM sale_order o, public.res_partner p '
            'WHERE p.id = o.partner_id AND o.company_id IS NOT NULL',
            'SELECT count(id) FROM sale_order WHERE company_id IS NOT NULL AND id IN '
            '(SELECT id FROM public.sale_order WHERE company_id IS NOT NULL)',
            'SELECT count(id) FROM "public"."sale_order" WHERE company_id IS NOT NULL',
            'SELECT count(id) FROM "sale_order" WHERE company_id IS NOT NULL',
        ]
        for sql in refused:
            with self.subTest(sql):
                response = self.post(self.body_of(sql))
                self.assertEqual(response.status_code, 403, response.text)
                self.assertEqual(self.error_of(response), 'not_allowed')
                self.assertNotIn('rows', response.json())
        # Positive control: the unqualified name answers.
        self.assertEqual(self.post(self.body_of(
            'SELECT count(id) FROM sale_order WHERE company_id IS NOT NULL')).status_code, 200)

    def test_a_qualified_column_cannot_reach_the_table(self):
        # The checker lets a column qualifier through, but it names no
        # table of its own: Postgres refuses it, and nothing comes back.
        response = self.post(self.body_of(
            'SELECT public.sale_order.client_order_ref FROM sale_order '
            'WHERE sale_order.company_id IS NOT NULL'))
        self.assertNotEqual(response.status_code, 200)
        self.assertNotIn('rows', response.json())
        self.assert_no_secret(response)

    def test_a_search_path_that_skips_the_views_runs_nothing(self):
        """Fail closed: when a name does not resolve to its view, no query
        runs. The test cursor shares its connection with the request, so a
        search path set here is the request's too."""
        self.env.cr.execute('SET search_path TO public, pg_temp')
        try:
            with self.assertLogs('odoo.addons.askariane_connect.models.live_read', 'ERROR') as logs:
                response = self.post(self.body_of(
                    'SELECT count(id) FROM sale_order WHERE company_id IS NOT NULL'))
            self.assertIn('company scope not in force', logs.output[0])
            self.assertEqual(response.status_code, 500, response.text)
            self.assertNotIn('rows', response.json())
        finally:
            self.env.cr.execute('RESET search_path')
        # Positive control: with the usual search path it answers.
        self.assertEqual(self.post(self.body_of(
            'SELECT count(id) FROM sale_order WHERE company_id IS NOT NULL')).status_code, 200)

    # ------------------------------------------------------ write and leftovers

    def test_write_is_refused_and_nothing_changes(self):
        sql = (f"UPDATE sale_order SET client_order_ref = 'pwned' WHERE id = {self.order_a.id} "
               "AND company_id IS NOT NULL")
        self.assertEqual(self.error_of(self.post(self.body_of(sql))), 'not_allowed')
        # With the checker out of the way, none of these runs: a statement
        # that is not a SELECT cannot stand inside the LIMIT wrapper, and
        # the READ ONLY transaction refuses a write that can (nextval).
        with patch.object(read_sql, 'check', lambda sql: (sql, None)):
            for statement in (sql, 'CREATE TEMPORARY TABLE scope_x (company_id int)',
                              'DROP VIEW sale_order'):
                response = self.post(self.body_of(statement))
                self.assertEqual(response.status_code, 422, statement)
            response = self.post(self.body_of(
                "SELECT nextval('sale_order_id_seq') AS n FROM sale_order WHERE company_id IS NOT NULL"))
            self.assertEqual(response.status_code, 422)
            self.assertIn('read-only', response.json()['detail'])
        self.assertIsNone(self.db_count('SELECT to_regclass(%s)', ['scope_x']))
        self.assertEqual(self.db_count(
            'SELECT count(*) FROM sale_order WHERE client_order_ref = %s', ['pwned']), 0)
        # Positive control: a plain SELECT of the same order works.
        self.assertEqual(self.read_one(
            f'SELECT count(id) FROM sale_order WHERE id = {self.order_a.id} '
            'AND company_id IS NOT NULL'), 1)

    def test_the_views_do_not_outlive_the_read(self):
        temp_views = ("SELECT count(*) FROM pg_class WHERE relnamespace = pg_my_temp_schema() "
                      "AND relkind = 'v'")
        every = self.db_count('SELECT count(id) FROM sale_order')
        self.assertGreater(every, self.db_count(
            'SELECT count(id) FROM sale_order WHERE company_id = %s', [self.company_a.id]))
        sql = 'SELECT count(id) FROM sale_order WHERE company_id IS NOT NULL'
        first = self.read_one(sql)
        # The test cursor shares the request's connection: a view left behind
        # would show here, and would shadow sale_order for this cursor too.
        self.assertEqual(self.db_count(temp_views), 0)
        self.assertEqual(self.db_count('SELECT count(id) FROM sale_order'), every)
        # After a failed read too.
        response = self.post(self.body_of(
            'SELECT count(id) / 0 FROM sale_order WHERE company_id IS NOT NULL'))
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.db_count(temp_views), 0)
        # The next read makes its views again, without "already exists".
        self.assertEqual(self.read_one(sql), first)
        self.assertEqual(self.db_count(temp_views), 0)
        self.assertEqual(self.log_outcomes(), ['ok', 'query_error', 'ok'])


@tagged('post_install', '-at_install')
class TestCheckerSchemaNames(TransactionCase):
    """The views hold only if the table itself cannot be named."""

    def test_schema_qualified_or_quoted_names_are_refused(self):
        for sql in ('SELECT id FROM public.sale_order WHERE company_id = 1',
                    'SELECT id FROM pg_temp.sale_order WHERE company_id = 1',
                    'SELECT relname FROM pg_catalog.pg_class WHERE company_id = 1',
                    'SELECT o.id FROM sale_order o JOIN public.res_partner p ON p.id = o.partner_id '
                    'WHERE o.company_id = 1',
                    'SELECT o.id FROM sale_order o, public.res_partner p WHERE o.company_id = 1',
                    'SELECT id FROM "public".sale_order WHERE company_id = 1',
                    'SELECT id FROM sale_order WHERE company_id = 1 AND id IN '
                    '(SELECT id FROM public.sale_order WHERE company_id = 1)'):
            with self.subTest(sql):
                statement, why = read_sql.check(sql)
                self.assertIsNone(statement)
                self.assertTrue(why)
        # Positive control.
        self.assertEqual(read_sql.check('SELECT id FROM sale_order WHERE company_id = 1'),
                         ('SELECT id FROM sale_order WHERE company_id = 1', None))

    def test_a_function_like_name_after_a_dot_is_refused(self):
        for sql in ('SELECT u.to_json FROM res_users u WHERE u.company_id = 1',
                    'SELECT p.concat FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.concat_ws FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.row_to_json FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.json_build_array FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.quote_literal FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.record_send FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.array_agg FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.string_agg FROM res_partner p WHERE p.company_id = 1',
                    'SELECT p.max FROM res_partner p WHERE p.company_id = 1',
                    'SELECT o.id FROM sale_order o JOIN res_partner p ON p.id = o.partner_id '
                    'WHERE o.company_id = 1 AND length(p.to_jsonb::text) > 0',
                    'SELECT id FROM res_partner WHERE company_id = 1 AND (id = 1'):
            with self.subTest(sql):
                statement, why = read_sql.check(sql)
                self.assertIsNone(statement)
                self.assertTrue(why)
        # Positive controls: ordinary qualified columns.
        for sql in ('SELECT u.login, u.active FROM res_users u WHERE u.company_id = 1',
                    'SELECT p.name, p.email, p.date FROM res_partner p WHERE p.company_id = 1',
                    'SELECT m.date, m.amount_total FROM account_move m WHERE m.company_id = 1',
                    'SELECT id FROM res_partner WHERE company_id = 1 AND (id = 1)'):
            with self.subTest(sql):
                self.assertEqual(read_sql.check(sql), (sql, None))

    def test_every_function_a_row_can_be_handed_to_alone_is_on_the_list(self):
        """Attribute notation calls a one-argument function. Every function
        in this Postgres that a whole row can be its one argument of (record,
        "any" or a polymorphic type) must be refused after a dot."""
        self.env.cr.execute("""
            SELECT DISTINCT p.proname FROM pg_proc p
             WHERE p.pronargs >= 1 AND p.pronargs - p.pronargdefaults <= 1
               AND p.proargtypes[0] IN ('record'::regtype, '"any"'::regtype,
                       'anyelement'::regtype, 'anynonarray'::regtype,
                       'anycompatible'::regtype, 'anycompatiblenonarray'::regtype)
             ORDER BY 1""")
        names = [name for name, in self.env.cr.fetchall()]
        self.assertIn('to_json', names, 'positive control: the query finds them')
        self.assertIn('concat', names)
        self.assertEqual([name for name in names if not read_sql._function_in_field_notation(name)], [])

    def test_no_business_column_is_refused_as_a_function(self):
        """The cost side: which real columns of a business table here have
        a function-like name, so cannot be read as alias.column. Only
        res_currency.position (position is on SAFE_FUNCTIONS), which still
        reads unqualified."""
        self.env.cr.execute("""
            SELECT c.relname, a.attname FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
              JOIN pg_attribute a ON a.attrelid = c.oid
             WHERE n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped
               AND c.relname = ANY(%s)""", [sorted(read_sql.BUSINESS_TABLES)])
        columns = self.env.cr.fetchall()
        self.assertGreater(len(columns), 100, 'positive control: the columns were found')
        self.assertEqual([(t, c) for t, c in columns if read_sql._function_in_field_notation(c)],
                         [('res_currency', 'position')])
        sql = 'SELECT name, position FROM res_currency WHERE company_id IS NULL'
        self.assertEqual(read_sql.check(sql), (sql, None))


@tagged('post_install', '-at_install')
class TestBeforeTheSignature(LiveReadMixin, TransactionCase):
    """N2: before the signature passes, the only database work is one SELECT
    of the stored values the signature is checked with."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._setup_connect()

    def test_one_read_before_the_signature(self):
        self.setup_live()
        self.env.flush_all()
        other_private, _ = new_platform_key()
        body = self.body_of()
        executed = []
        real_execute = type(self.env.cr).execute

        def spy(cr, query, params=None, log_exceptions=True):
            text = str(getattr(query, 'code', query))
            # Odoo's assertRaises wraps the call in a savepoint of its own.
            if not text.startswith(('SAVEPOINT', 'ROLLBACK TO SAVEPOINT', 'RELEASE SAVEPOINT')):
                executed.append(text)
            return real_execute(cr, query, params, log_exceptions)

        service = self.env['askariane.connect.read']
        with patch.object(type(self.env.cr), 'execute', spy):
            with self.assertRaises(live_read.ReadError) as refused:
                service._authenticate(self.headers_for(body, private=other_private), body)
        self.assertEqual(refused.exception.code, 'bad_signature')
        self.assertEqual(len(executed), 1, executed)
        self.assertTrue(executed[0].startswith('SELECT key, value FROM ir_config_parameter'))
        # Positive control: the same request, signed by the platform key,
        # passes, and only then reads the rest of the connection.
        executed.clear()
        with patch.object(type(self.env.cr), 'execute', spy):
            request, conn = service._authenticate(self.headers_for(body), body)
        self.assertEqual(conn['key_id'], 'k_abc123')
        self.assertTrue(executed[0].startswith('SELECT key, value FROM ir_config_parameter'))
