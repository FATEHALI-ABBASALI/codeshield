"""v6 held-out fixture (created BEFORE v6 rule edits):
Constant-membership guard + multi-line compound boolean redirect guard MUST be suppressed;
weak/misplaced/non-exiting traps MUST remain reported.
"""

import logging
from urllib.parse import urlparse

import requests
from flask import Flask, abort, redirect, request

app = Flask(__name__)
ALLOWED_REPORTS = {"summary", "quarterly", "audit"}
ALLOWED_UPSTREAMS = {"api.service.org"}


@app.route("/report")
def safe_report():
    slug = request.args.get("slug", "")
    if slug not in ALLOWED_REPORTS:
        abort(400)
    with open(f"/var/reports/{slug}.txt", "r", encoding="utf-8") as fh:
        return fh.read()


@app.route("/jump")
def safe_jump():
    dest = request.args.get("to", "/")
    parsed = urlparse(dest)
    if (
        parsed.scheme
        or parsed.netloc
        or not dest.startswith("/")
        or dest.startswith("//")
        or "\\" in dest
    ):
        abort(400)
    return redirect(dest)


@app.route("/bad-ssrf-substr")
def bad_ssrf_substr():
    target = request.args.get("url", "")
    if "api.service.org" in target:
        return requests.get(target, timeout=5).text
    return "denied", 400


@app.route("/bad-ssrf-log")
def bad_ssrf_log():
    target = request.args.get("url", "")
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_UPSTREAMS:
        logging.warning("blocked host?")
    return requests.get(target, timeout=5).text
