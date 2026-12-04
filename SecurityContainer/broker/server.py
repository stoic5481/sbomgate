"""Agent-only API. Reviewer decisions are deliberately not HTTP endpoints."""
from concurrent.futures import ThreadPoolExecutor
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading


def create_server(broker, host='127.0.0.1', port=8766):
    token = broker.token_file.read_text().strip()
    if len(token) < 32:
        raise ValueError('Agent token must contain at least 32 characters')
    pool = ThreadPoolExecutor(max_workers=2)
    slots = threading.BoundedSemaphore(2)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *args):
            pass

        def respond(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def authorized(self):
            given = self.headers.get('Authorization', '')
            if not hmac.compare_digest(given.encode(), ('Bearer ' + token).encode()):
                self.respond(401, {'error': 'Agent authentication required'})
                return False
            return True

        def do_GET(self):
            if not self.authorized():
                return
            try:
                parts = self.path.split('/')
                if len(parts) != 3 or parts[1] != 'jobs':
                    self.respond(404, {'error': 'Not found'})
                    return
                self.respond(200, broker.store.get(parts[2]))
            except (ValueError, KeyError) as error:
                self.respond(404, {'error': str(error)})

        def do_POST(self):
            if not self.authorized():
                return
            parts = self.path.split('/')
            create = self.path == '/jobs'
            install = len(parts) == 4 and parts[1] == 'jobs' and parts[3] == 'install'
            if not create and not install:
                self.respond(404, {'error': 'Not found'})
                return
            acquired = False
            submitted = False
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 16384 or self.headers.get('Transfer-Encoding'):
                    raise ValueError('Request body must be 1–16384 bytes')
                payload = json.loads(self.rfile.read(size))
                if not isinstance(payload, dict):
                    raise ValueError('JSON object required')
                acquired = slots.acquire(blocking=False)
                if not acquired:
                    self.respond(503, {'error': 'Broker busy; retry later'})
                    return
                if create:
                    job = broker.create(payload.get('requirements'), payload.get('reason', ''),
                                        payload.get('requested_by', 'agent'))
                    operation = broker.prepare
                else:
                    job = broker.store.get(parts[2])
                    if job['status'] != 'APPROVED':
                        raise PermissionError('Installation requires human approval')
                    operation = broker.install
                future = pool.submit(operation, job['id'])
                submitted = True
                future.add_done_callback(lambda result: slots.release())
                self.respond(202, job)
            except PermissionError as error:
                self.respond(403, {'error': str(error)})
            except (ValueError, KeyError, TypeError) as error:
                self.respond(400, {'error': str(error)})
            finally:
                if acquired and not submitted:
                    slots.release()

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def server_close(self):
            super().server_close()
            pool.shutdown(wait=True)

    return Server((host, port), Handler)
