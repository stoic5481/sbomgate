from __future__ import annotations

import json
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .core import SBOMManager
from .models import PackageRequest, RequestContext


def _request_dict(manager: SBOMManager, item) -> dict:
    scan = manager.approvals.get_scan(item.scan_id)
    return {
        "request_id": item.id,
        "status": item.status.value,
        "package": asdict(item.package),
        "context": asdict(item.context),
        "created_at": item.created_at,
        "decided_at": item.decided_at,
        "approver": item.approver,
        "scan": {
            "id": scan.id,
            "status": scan.status.value,
            "findings": [asdict(finding) for finding in scan.findings],
            "scanner_version": scan.scanner_version,
            "ruleset_version": scan.ruleset_version,
            "scanned_at": scan.scanned_at,
            "error": scan.error,
        } if scan else None,
    }


def _handler(manager: SBOMManager):
    class RequestHandler(BaseHTTPRequestHandler):
        server_version = "sbomgate/0.1"

        def _json(self, status: int, value: dict | list) -> None:
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"error": message})

        def do_POST(self) -> None:
            if self.path != "/requests":
                self._error(404, "Not found")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length))
                package = PackageRequest(
                    payload["ecosystem"], payload["name"], payload.get("version"))
                context_values = payload.get("context", {})
                allowed = RequestContext.__dataclass_fields__
                context = RequestContext(**{
                    key: value for key, value in context_values.items() if key in allowed
                })
                result = manager.request_add(package, context)
                response = {
                    "decision": result.decision.value,
                    "reason": result.reason,
                    "request_id": result.request_id,
                    "package": asdict(result.package),
                    "trusted": result.trusted,
                    "in_sbom": result.in_sbom,
                    "scan": {
                        "status": result.scan.status.value,
                        "findings": [asdict(finding) for finding in result.scan.findings],
                    } if result.scan else None,
                }
                self._json(200, response)
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
                self._error(400, str(error))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            parts = [part for part in parsed.path.split("/") if part]
            if parts == ["requests"]:
                self._json(200, [
                    _request_dict(manager, item) for item in manager.approvals.list()
                ])
                return
            if len(parts) not in (2, 3) or parts[0] != "requests":
                self._error(404, "Not found")
                return
            request_id = parts[1]
            item = manager.approvals.get(request_id)
            if item is None:
                self._error(404, f"Unknown request: {request_id}")
                return
            if len(parts) == 3:
                if parts[2] != "wait":
                    self._error(404, "Not found")
                    return
                try:
                    timeout = float(parse_qs(parsed.query).get("timeout", ["1800"])[0])
                    if timeout <= 0:
                        raise ValueError("timeout must be greater than zero")
                except ValueError as error:
                    self._error(400, str(error))
                    return
                item = manager.wait_for_decision(request_id, timeout)
                if item is None:
                    self._json(200, {"request_id": request_id, "status": "TIMED_OUT"})
                    return
            self._json(200, _request_dict(manager, item))

        def log_message(self, format: str, *args) -> None:
            return

    return RequestHandler


def create_server(manager: SBOMManager, host: str = "127.0.0.1",
                  port: int = 8765) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("The unauthenticated local service must bind to loopback")
    return ThreadingHTTPServer((host, port), _handler(manager))
