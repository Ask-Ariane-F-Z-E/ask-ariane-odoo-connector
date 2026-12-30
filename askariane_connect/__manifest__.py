{
    'name': 'Ask Ariane OS',
    'version': '18.0.0.5.0',
    'summary': 'Connect this Odoo to Ask Ariane for a free business diagnostic',
    'description': """
Connect your Odoo to Ask Ariane in a few clicks. An administrator ticks the
companies Ask Ariane may read, signs in on askariane.ai, and confirms inside
Odoo. Your Odoo then sends a small snapshot of counts (customers, products,
users, open quotations, open invoices, monthly sales totals) right away, and
again every day, for the approved companies only. No names, no free text, no customer records.

Live data (off unless the Ask Ariane account owner turns it on at
askariane.ai): Ask Ariane may then send this Odoo one read-only SQL query at a
time, signed with Ask Ariane's key, to answer the owner's questions. Only
business tables are readable (sales, products, stock, invoices, contacts and
users, CRM, currencies and countries), never passwords, keys, pay, HR or
settings tables. A read only ever sees the companies approved at connect:
records of any other company in this Odoo are hidden from it. A read never
sees a credential column (password, key, token, secret, signature, hash),
not even through a whole-row query. Each query runs read-only with a 10
second limit and at most 50 rows, one at a time and at most 30 a minute.
Ask Ariane > Read log lists every read (no data in it).

The key is made inside your Odoo; Ask Ariane holds only the public half.
The private connection key is stored in this Odoo's system parameters, so
Odoo administrators (Settings access) can see it.
Disconnect at any time, from Odoo or from askariane.ai.
""",
    'author': 'Ask Ariane',
    'maintainer': 'Ask Ariane',
    'website': 'https://askariane.ai',
    'support': 'support@askariane.ai',
    'license': 'LGPL-3',
    'category': 'Productivity',
    'depends': ['base', 'web'],
    'external_dependencies': {'python': ['cryptography', 'requests']},
    'data': [
        'security/ir.model.access.csv',
        'data/connect_cron.xml',
        'views/connect_views.xml',
        'views/confirm_templates.xml',
    ],
    'installable': True,
    'application': True,
}
