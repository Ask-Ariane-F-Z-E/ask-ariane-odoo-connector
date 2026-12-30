# Ask Ariane OS (`askariane_connect`)

Connects an Odoo 18 database (Odoo.sh or self-hosted) to Ask Ariane for a free
business diagnostic. Design: ADR-0046 rev 2 (one-time code exchange with PKCE,
an Ed25519 key made inside Odoo, final confirmation inside Odoo).

- **Connect**: Ask Ariane > Connection (Settings administrators only). Tick 1-10
  companies, sign in on askariane.ai, confirm in Odoo.
- **Snapshot**: one right after Confirm (after the ack commits, in its own
  transaction; a failure is logged and left to the daily run), then a daily cron
  sends `snapshot.v1` counts for the approved companies
  only. Every count filters on `company_id = <that company>`; records with no
  company (shared) are not counted. Sales and invoice counts are 0 when those
  apps are not installed. The store page (`static/description/index.html`) lists
  every field sent.
- **Where the key lives**: the private connection key is stored in Odoo system
  parameters (`askariane_connect.private_key`), so it is visible to Odoo
  administrators (Settings access). Disconnecting wipes it.
- **Address**: `web.base.url` must be `https://<host>` on the standard port;
  an international host name is sent in punycode, another port is refused.
- **Origin pin**: nothing is signed or sent when `web.base.url` no longer matches
  the address pinned at connect.
- **Key rotation**: the cron rotates the key when fewer than 30 days remain.
- **Live reads** (contract T-064): `POST /askariane/read`, one read-only SQL
  query from Ask Ariane, signed with Ask Ariane's platform read key (its public
  half arrives in the ack and snapshot replies and is stored in
  `askariane_connect.read_key_id` / `.read_public_key`). The on/off switch is on
  Ask Ariane's side, off by default. The app checks the signature, the nonce,
  and the SQL (`models/read_sql.py`, a copy of Ask Ariane's own checker), then
  runs it READ ONLY with a 10 s timeout, capped inside Postgres
  (`SELECT * FROM (<sql>) AS q LIMIT 51`, read through a server-side cursor),
  and returns at most 50 rows, signed with the connection key. One read at a
  time and at most 30 a minute per database (`429 busy` otherwise). Before
  the signature passes, the only database work is one SELECT of the stored
  key id, origin and read key the signature is checked with. Ask Ariane > Read
  log shows every read (sha256 of the SQL, rows, ms, outcome; never data).
  A read only ever sees the companies approved at Connect: inside the read's
  transaction every business table is shadowed by a temporary view of the
  approved companies' rows (shared NULL-company contacts, products, price
  lists, teams, locations and campaigns stay visible; product variants follow
  their template), and a schema-qualified table name is refused. Each view
  lists its columns and leaves out every column named like a credential
  (password, key, token, secret, totp, oauth, signup, signature, hash ...),
  so a read never sees a credential column, not even through a whole-row
  form such as `u.to_json`, which the checker refuses as well. Details in
  `models/live_read.py`.
- **Disconnect**: a signed disconnect, then the local key is wiped whatever the
  answer.
- **Neutralize**: `data/neutralize.sql` wipes every `askariane_connect.*`
  parameter and every connect attempt on a staging or dev copy.

Endpoints default to `https://askariane.ai/connect/odoo` and
`https://api.askariane.ai`. They can be changed only in the Odoo server config
file (`askariane_connect_page`, `askariane_connect_api_base`), for testing.

Tests: `odoo -i askariane_connect --test-enable --test-tags /askariane_connect`.
They never reach the network.

License: LGPL-3.
