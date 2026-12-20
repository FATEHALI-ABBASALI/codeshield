"""Generalized v4 dev fixture: guard-style safe patterns (Python).
Expected: zero findings >= Medium, nothing Confirmed, risk level Minimal.
"""

import ipaddress
import os
import random
import re
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
from flask import Flask, abort, redirect, request, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)

TRUSTED_HOSTS = {"api.service.local", "cdn.service.local"}
ASSET_DIR = Path("/var/data/assets").resolve()
SAFE_NAME_RE = re.compile(r"^[a-z0-9_-]+\.txt$")


def check_outbound_target(candidate_url: str) -> bool:
    parsed = urlparse(candidate_url)
    return parsed.scheme == "https" and parsed.hostname in TRUSTED_HOSTS


@app.route("/fetch-allowlist")
def fetch_allowlist():
    target = request.args.get("endpoint", "")
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in TRUSTED_HOSTS:
        abort(400)
    resp = requests.get(target, timeout=5, allow_redirects=False)
    return {"status": resp.status_code}


@app.route("/fetch-helper")
def fetch_helper():
    endpoint = request.args.get("endpoint", "")
    if not check_outbound_target(endpoint):
        abort(400)
    resp = requests.get(endpoint, timeout=5, allow_redirects=False)
    return {"status": resp.status_code}


@app.route("/redirect-rel")
def redirect_rel():
    dest = request.args.get("return_to", "/")
    parsed = urlparse(dest)
    if parsed.scheme or parsed.netloc or not dest.startswith("/") or dest.startswith("//") or "\\" in dest:
        abort(400)
    return redirect(dest)


@app.route("/asset-contained")
def asset_contained():
    fname = request.args.get("item", "")
    if not SAFE_NAME_RE.fullmatch(fname):
        abort(400)
    full = os.path.realpath(os.path.join(str(ASSET_DIR), fname))
    if not full.startswith(str(ASSET_DIR) + os.sep):
        abort(403)
    with open(full, "r", encoding="utf-8") as fh:
        return fh.read()


@app.route("/asset-secure-fn")
def asset_secure_fn():
    fname = secure_filename(request.args.get("item", ""))
    return send_from_directory(str(ASSET_DIR), fname)


@app.route("/ping-ip")
def ping_ip():
    host = request.args.get("addr", "")
    try:
        validated = str(ipaddress.ip_address(host))
    except ValueError:
        abort(400)
    subprocess.run(["ping", "-c", "1", validated], shell=False, check=True)
    return {"ok": True}


def pick_banner_quote(quotes):
    # Non-security UI sampling must NOT trigger CWE-330
    return random.choice(quotes)
