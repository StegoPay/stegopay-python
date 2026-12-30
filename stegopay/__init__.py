"""StegoPay Python SDK: create crypto checkouts and verify webhooks. No dependencies.

    import stegopay
    client = stegopay.Client()                      # STEGOPAY_API_KEY
    p = client.payments.create(amount_usd="49.99", order_id="order_1234")
    redirect(p["checkout_url"])

    event = stegopay.verify_webhook(raw_body, request.headers)   # STEGOPAY_WEBHOOK_SECRET
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

__version__ = "0.1.3"
DEFAULT_BASE_URL = "https://api.stegopay.com"  # used when neither base_url nor STEGOPAY_API_URL is set
__all__ = ["Client", "StegoPayError", "WebhookVerificationError", "verify_webhook", "is_paid"]


class StegoPayError(Exception):
    def __init__(self, message: str, status: int, body: Any):
        super().__init__(message)
        self.status, self.body = status, body


class WebhookVerificationError(Exception):
    pass


class Client:
    def __init__(self, api_key: str | None = None, base_url: str | None = None, timeout: float = 15):
        self.api_key = api_key or os.environ.get("STEGOPAY_API_KEY")
        self.base_url = (base_url or os.environ.get("STEGOPAY_API_URL") or DEFAULT_BASE_URL).rstrip("/")
        if not self.api_key:
            raise ValueError("StegoPay: missing api_key (or STEGOPAY_API_KEY)")
        self.timeout = timeout
        self.payments = _Payments(self)

    @property
    def test_mode(self) -> bool:
        return self.api_key.startswith("stego_test_")

    def request(self, method: str, path: str, body: Any = None, query: Mapping[str, Any] | None = None) -> Any:
        url = self.base_url + path
        q = {k: v for k, v in (query or {}).items() if v is not None}
        if q:
            url += "?" + urllib.parse.urlencode(q)
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json",
            "User-Agent": f"stegopay-python/{__version__}"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                text = r.read().decode()
                return json.loads(text) if text else None
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = text
            msg = f"HTTP {e.code}"
            if isinstance(parsed, dict):
                for k in ("detail", "error"):
                    if isinstance(parsed.get(k), str):
                        msg = parsed[k]
                        break
            raise StegoPayError(msg, e.code, parsed) from None


class _Payments:
    def __init__(self, c: Client):
        self._c = c

    def create(self, *, amount_usd: str, order_id: str | None = None, description: str | None = None,
               success_url: str | None = None, cancel_url: str | None = None,
               metadata: dict | None = None, assets: list[str] | None = None,
               appearance: dict | None = None) -> dict:
        """Create a hosted-checkout payment; send the customer to the returned checkout_url.
        The same order_id and amount again returns the same payment (safe to retry).

        appearance changes how this checkout looks, on top of the design saved in the dashboard: logo (https URL),
        accent and background ("#rrggbb"), theme, font, radius (0 to 24), layout and panel. None means the default."""
        if not isinstance(amount_usd, str):
            raise TypeError('amount_usd must be a string such as "49.99" (floats lose cents)')
        body = {k: v for k, v in dict(amount_usd=amount_usd, order_id=order_id, description=description,
                                      success_url=success_url, cancel_url=cancel_url, metadata=metadata,
                                      assets=assets, appearance=appearance).items() if v is not None}
        return self._c.request("POST", "/v1/payments", body)

    def retrieve(self, payment_id: str) -> dict:
        return self._c.request("GET", "/v1/payments/" + urllib.parse.quote(payment_id, safe=""))

    def list(self, *, status: str | None = None, limit: int | None = None, before_id: str | None = None) -> list:
        return self._c.request("GET", "/v1/payments", query={"status": status, "limit": limit, "before_id": before_id})


def _header(headers: Mapping[str, Any], name: str) -> str:
    get = getattr(headers, "get", None)
    if get is not None:
        v = get(name) or get(name.lower())
        if v:
            return str(v)
    for k, v in headers.items():
        if k.lower() == name.lower():
            return str(v)
    return ""


def verify_webhook(raw_body: bytes | str, headers: Mapping[str, Any], secret: str | None = None,
                   tolerance: int = 300, now: float | None = None) -> dict:
    """Check the X-Stego-Signature and timestamp of a webhook and return the parsed event.

    raw_body must be the exact bytes received (Flask: request.get_data(), FastAPI: await request.body(),
    Django: request.body). Raises WebhookVerificationError if it isn't from StegoPay or is too old.
    Deduplicate by event["event_id"]: events can arrive more than once."""
    secret = secret or os.environ.get("STEGOPAY_WEBHOOK_SECRET")
    if not secret:
        raise WebhookVerificationError("missing webhook secret (STEGOPAY_WEBHOOK_SECRET)")
    if isinstance(raw_body, str):
        raw_body = raw_body.encode()
    if not isinstance(raw_body, (bytes, bytearray)):
        raise WebhookVerificationError("pass the raw request body (bytes), not a parsed object")
    ts = _header(headers, "X-Stego-Timestamp")
    sig = _header(headers, "X-Stego-Signature").strip().lower()
    if not ts.isdigit() or not sig:
        raise WebhookVerificationError("missing X-Stego-Timestamp or X-Stego-Signature")
    if abs((time.time() if now is None else now) - int(ts)) > tolerance:
        raise WebhookVerificationError("timestamp too old or in the future")
    expected = hmac.new(secret.encode(), ts.encode() + b"." + bytes(raw_body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise WebhookVerificationError("signature does not match")
    return json.loads(raw_body)


def is_paid(event: Mapping[str, Any]) -> bool:
    """True when the order is paid in full (payment.paid or payment.paid_late)."""
    return event.get("type") in ("payment.paid", "payment.paid_late")
