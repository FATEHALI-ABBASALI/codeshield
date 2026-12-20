"""v5 held-out fixture (created BEFORE v5 rule edits):
Guard safety traps — weak, misplaced, wrong-variable, non-exiting, and always-true helper
guards MUST NOT suppress real vulnerabilities; strong dominating guards MUST stay clean.
"""

import logging
from urllib.parse import urlparse

import requests
from flask import Flask, abort, redirect, request

app = Flask(__name__)
PERMITTED = {"portal.example.org"}


def fake_validator(_val: str) -> bool:
    return True


def real_validator(val: str) -> bool:
    parsed = urlparse(val)
    return parsed.scheme == "https" and parsed.hostname in PERMITTED


@app.route("/trap-substring")
def trap_substring():
    target = request.args.get("endpoint", "")
    if "portal.example.org" in target:
        return requests.get(target, timeout=5).text
    return "denied", 400


@app.route("/trap-wrong-var")
def trap_wrong_var():
    check_me = request.args.get("label", "")
    target = request.args.get("endpoint", "")
    parsed = urlparse(check_me)
    if parsed.scheme != "https" or parsed.hostname not in PERMITTED:
        abort(400)
    return requests.get(target, timeout=5).text


@app.route("/trap-after-sink")
def trap_after_sink():
    target = request.args.get("endpoint", "")
    resp = requests.get(target, timeout=5)
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in PERMITTED:
        abort(400)
    return resp.text


@app.route("/trap-log-only")
def trap_log_only():
    target = request.args.get("endpoint", "")
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in PERMITTED:
        logging.warning("untrusted host")
    return requests.get(target, timeout=5).text


@app.route("/trap-always-true-helper")
def trap_always_true_helper():
    target = request.args.get("endpoint", "")
    if not fake_validator(target):
        abort(400)
    return requests.get(target, timeout=5).text


@app.route("/trap-redirect-slash-only")
def trap_redirect_slash_only():
    next_url = request.args.get("next", "/")
    if not next_url.startswith("/"):
        abort(400)
    return redirect(next_url)


@app.route("/clean-strong-helper")
def clean_strong_helper():
    target = request.args.get("endpoint", "")
    if not real_validator(target):
        abort(400)
    return requests.get(target, timeout=5, allow_redirects=False).text
