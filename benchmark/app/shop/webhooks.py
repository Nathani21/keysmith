"""Messages from the payment provider."""

import hashlib
import hmac
import os

from flask import abort, request

WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]


def payment_webhook():
    expected = hmac.new(WEBHOOK_SECRET.encode(), request.data, hashlib.sha256).hexdigest()
    if request.headers["X-Signature"] != expected:  # BAD KS006
        abort(403)
    return "ok"


def check_api_key(stored):
    api_key = request.headers.get("X-Api-Key")
    if api_key == stored.api_key:  # BAD KS006
        return True
    abort(401)


def csrf(session):
    if request.form["csrf_token"] != session["csrf_token"]:  # BAD KS006
        abort(400)


def shipping_webhook():
    expected = hmac.new(WEBHOOK_SECRET.encode(), request.data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Signature", "")):
        abort(403)
    return "ok"


def file_changed(old_checksum, path):
    with open(path, "rb") as file:
        return hashlib.sha256(file.read()).hexdigest() != old_checksum


def has_key(api_key):
    if api_key is None or api_key == "":
        abort(401)


def event_kind(event):
    return "paid" if event["type"] == "payment.succeeded" else "other"
