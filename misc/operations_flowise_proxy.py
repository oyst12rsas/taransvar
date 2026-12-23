#!/usr/bin/env python3
"""Loopback operations endpoint for an HTTPS reverse proxy on the Flowise host."""
import hmac
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROUTE = '/operations/predict'
REQUEST_LIMIT = 1024 * 1024
# The question can expand again when Flowise serializes its echo.
UPSTREAM_LIMIT = 8 * REQUEST_LIMIT
WORKER_LIMIT = 256_000


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class OperationsHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, *_args):
        # Paths and upstream failures can contain identifiers or prompt text.
        pass

    def reply(self, status, body):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != ROUTE:
            return self.reply(404, b'{}')
        authorization = self.headers.get('Authorization', '').encode('latin-1')
        if not hmac.compare_digest(authorization, self.server.authorization):
            return self.reply(401, b'{}')
        try:
            length = int(self.headers.get('Content-Length', ''))
        except ValueError:
            return self.reply(400, b'{}')
        if length <= 0 or self.headers.get('Transfer-Encoding'):
            return self.reply(400, b'{}')
        if length > REQUEST_LIMIT:
            return self.reply(413, b'{}')
        try:
            incoming = json.loads(self.rfile.read(length))
        except (ValueError, RecursionError):
            return self.reply(400, b'{}')
        if not isinstance(incoming, dict) or not isinstance(incoming.get('question'), str):
            return self.reply(400, b'{}')

        request = Request(self.server.prediction_url,
                          data=json.dumps({'question': incoming['question']}).encode(),
                          headers=self.server.upstream_headers)
        try:
            with build_opener(NoRedirect).open(request, timeout=180) as upstream:
                raw = upstream.read(UPSTREAM_LIMIT + 1)
            if len(raw) > UPSTREAM_LIMIT:
                return self.reply(502, b'{}')
            envelope = json.loads(raw)
        except HTTPError as error:
            error.close()
            status = error.code if 400 <= error.code <= 599 else 502
            return self.reply(status, b'{}')
        except TimeoutError:
            return self.reply(504, b'{}')
        except (URLError, OSError, HTTPException, ValueError, RecursionError):
            return self.reply(502, b'{}')

        answer = envelope.get('text') if isinstance(envelope, dict) else None
        if not isinstance(answer, str):
            return self.reply(502, b'{}')
        body = json.dumps({'text': answer}, separators=(',', ':'), ensure_ascii=False).encode(
            'utf-8', errors='backslashreplace')
        if len(body) > WORKER_LIMIT:
            return self.reply(502, b'{}')
        return self.reply(200, body)


class OperationsServer(HTTPServer):
    def __init__(self, address, prediction_url, worker_key, upstream_key):
        self.authorization = ('Bearer ' + worker_key).encode('ascii')
        self.prediction_url = prediction_url
        self.upstream_headers = {'Content-Type': 'application/json'}
        if upstream_key:
            self.upstream_headers['Authorization'] = 'Bearer ' + upstream_key
        super().__init__(address, OperationsHandler)

    def handle_error(self, request, client_address):
        # Avoid tracebacks for disconnected clients and sensitive upstream URLs.
        pass


def main():
    try:
        prediction_url = os.environ['OPERATIONS_FLOWISE_URL']
        parsed = urlsplit(prediction_url)
        if (parsed.scheme not in ('http', 'https') or not parsed.hostname
                or parsed.username or parsed.password):
            raise ValueError('Invalid upstream URL')
        worker_key = Path(os.environ['OPERATIONS_WORKER_KEY_FILE']).read_text().strip()
        upstream_key_file = os.environ.get('OPERATIONS_FLOWISE_KEY_FILE')
        upstream_key = Path(upstream_key_file).read_text().strip() if upstream_key_file else ''
        if not worker_key or (upstream_key_file and not upstream_key):
            raise ValueError('Empty credential')
        port = int(os.environ.get('OPERATIONS_PROXY_PORT', '8091'))
        if not 1 <= port <= 65535:
            raise ValueError('Invalid listen port')
        server = OperationsServer(('127.0.0.1', port), prediction_url, worker_key, upstream_key)
    except (KeyError, ValueError, OSError):
        raise SystemExit('Operations proxy configuration or listener unavailable.') from None
    with server:
        server.serve_forever()


if __name__ == '__main__':
    main()
