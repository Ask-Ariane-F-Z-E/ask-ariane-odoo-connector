"""POST /askariane/read: Ask Ariane's live read of this Odoo (contract T-064).

auth='none' and csrf=False on purpose: the caller is Ask Ariane's server, not
a browser session. The request is authenticated by its Ed25519 signature
(models/live_read.py), and nothing is written before that passes. The
session is never saved, so no cookie is set.
"""
from odoo import http
from odoo.http import request

from ..models import wire

HEADERS = [
    ('Content-Type', 'application/json'),
    ('Cache-Control', 'no-store'),
    ('X-Content-Type-Options', 'nosniff'),
]


class AskArianeReadController(http.Controller):

    # readonly=False: auth='none' routes default to a read-only request cursor
    # in Odoo 18; the nonce and the read log need their own read/write cursors.
    @http.route(wire.READ_PATH, type='http', auth='none', methods=['POST'], csrf=False,
                save_session=False, readonly=False)
    def read(self, **kwargs):
        httprequest = request.httprequest
        # Read in full even when too large (bounded by Odoo's max_content_length):
        # a body left unread keeps the connection hanging. _serve refuses > 16 KB.
        body = httprequest.get_data()
        service = request.env(su=True)['askariane.connect.read']
        status, reply, signature = service._serve(httprequest.headers, body)
        headers = list(HEADERS)
        if signature:
            headers.append(('X-Ariane-Reply-Sig', signature))
        return request.make_response(reply, headers=headers, status=status)
