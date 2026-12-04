import json
import threading
from urllib.request import Request, urlopen

import pytest

from manager.service import create_server
from test_manager import manager


def test_local_service_creates_contextual_request(manager):
    server = create_server(manager, port=0)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        payload = json.dumps({
            "ecosystem": "pypi",
            "name": "httpx",
            "version": "2.32.5",
            "context": {
                "project": "payments",
                "requested_by": "agent/session-1",
                "justification": "HTTP client",
            },
        }).encode()
        request = Request(
            f"http://127.0.0.1:{server.server_port}/requests",
            data=payload, headers={"Content-Type": "application/json"},
        )
        with urlopen(request, timeout=2) as response:
            result = json.load(response)
        assert result["decision"] == "REQUIRE_APPROVAL"
        with urlopen(
            f"http://127.0.0.1:{server.server_port}/requests/{result['request_id']}",
            timeout=2,
        ) as response:
            stored = json.load(response)
        assert stored["context"]["project"] == "payments"
        assert stored["scan"]["status"] == "CLEAN"
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def test_local_service_refuses_public_binding(manager):
    with pytest.raises(ValueError, match="loopback"):
        create_server(manager, host="0.0.0.0", port=0)
