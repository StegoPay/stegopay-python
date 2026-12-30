import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import stegopay

V = json.loads((pathlib.Path(__file__).parents[1] / "fixtures" / "webhook-vectors.json").read_text())


def test_verifies_engine_vectors():
    for c in V["cases"]:
        h = {"x-stego-timestamp": str(c["timestamp"]), "X-Stego-Signature": c["signature"]}
        assert stegopay.verify_webhook(c["body"].encode(), h, V["secret"], now=c["timestamp"]) == json.loads(c["body"])


def test_rejects_bad_webhooks():
    c = V["cases"][0]
    h = {"X-Stego-Timestamp": str(c["timestamp"]), "X-Stego-Signature": c["signature"]}
    E = stegopay.WebhookVerificationError
    with pytest.raises(E, match="does not match"):
        stegopay.verify_webhook(c["body"].replace("49.99", "4999.00"), h, V["secret"], now=c["timestamp"])
    with pytest.raises(E, match="too old"):
        stegopay.verify_webhook(c["body"], h, V["secret"], now=c["timestamp"] + 301)
    with pytest.raises(E, match="raw request body"):
        stegopay.verify_webhook(json.loads(c["body"]), h, V["secret"], now=c["timestamp"])
    with pytest.raises(E, match="missing X-Stego"):
        stegopay.verify_webhook(c["body"], {}, V["secret"], now=c["timestamp"])
    assert stegopay.is_paid({"type": "payment.paid_late"}) and not stegopay.is_paid({"type": "payment.expired"})


class _H(BaseHTTPRequestHandler):
    seen: list = []

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        _H.seen.append((self.command, self.path, self.headers.get("Authorization"), self.rfile.read(n)))
        code, body = (200, {"payment_id": "pay_1"}) if self.command == "POST" else (404, {"detail": "no such payment"})
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    do_GET = do_POST = _go

    def log_message(self, *a):
        pass


def test_client_against_a_local_server():
    srv = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = stegopay.Client("stego_test_k", f"http://127.0.0.1:{srv.server_port}/")
        assert c.test_mode
        assert c.payments.create(amount_usd="49.99", order_id="o1") == {"payment_id": "pay_1"}
        m, path, auth, body = _H.seen[-1]
        assert (m, path, auth, json.loads(body)) == ("POST", "/v1/payments", "Bearer stego_test_k", {"amount_usd": "49.99", "order_id": "o1"})
        with pytest.raises(stegopay.StegoPayError) as e:
            c.payments.retrieve("pay/x")
        assert e.value.status == 404 and str(e.value) == "no such payment" and _H.seen[-1][1] == "/v1/payments/pay%2Fx"
        with pytest.raises(TypeError):
            c.payments.create(amount_usd=49.99)
        c.payments.create(amount_usd="1.00", appearance={"accent": "#2340c7", "logo": None})
        assert json.loads(_H.seen[-1][3]) == {"amount_usd": "1.00", "appearance": {"accent": "#2340c7", "logo": None}}
    finally:
        srv.shutdown()


def test_needs_key_and_url_defaults(monkeypatch):
    monkeypatch.delenv("STEGOPAY_API_KEY", raising=False)
    monkeypatch.delenv("STEGOPAY_API_URL", raising=False)
    with pytest.raises(ValueError, match="api_key"):
        stegopay.Client(base_url="https://x")
    assert stegopay.Client(api_key="k").base_url == "https://api.stegopay.com"
    monkeypatch.setenv("STEGOPAY_API_URL", "")  # an empty line in .env counts as unset
    assert stegopay.Client(api_key="k").base_url == "https://api.stegopay.com"
    monkeypatch.setenv("STEGOPAY_API_URL", "https://env.example/")
    assert stegopay.Client(api_key="k").base_url == "https://env.example"
    assert stegopay.Client(api_key="k", base_url="https://opt.example").base_url == "https://opt.example"


class _E(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(400)
        self.end_headers()
        self.wfile.write(b'{"error": "unknown asset"}')

    def log_message(self, *a):
        pass


def test_errors_also_carry_the_engine_error_message():
    srv = HTTPServer(("127.0.0.1", 0), _E)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = stegopay.Client("stego_test_k", f"http://127.0.0.1:{srv.server_port}")
        with pytest.raises(stegopay.StegoPayError) as e:
            c.payments.create(amount_usd="1.00")
        assert e.value.status == 400 and str(e.value) == "unknown asset"
    finally:
        srv.shutdown()
