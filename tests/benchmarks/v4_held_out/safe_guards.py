"""v4 held-out safe guard-style Flask fixture (created BEFORE any v4 rule changes)."""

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
TRUSTED_API_HOSTS = {"hooks.company.example", "notify.company.example"}
STATIC_ROOT = Path("/srv/exports").resolve()
SAFE_TOKEN_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def _is_permitted_endpoint(raw_url: str) -> bool:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https":
        return False
    return parsed.hostname in TRUSTED_API_HOSTS


@app.route("/outbound")
def outbound_call():
    dest = request.args.get("dest", "")
    if not _is_permitted_endpoint(dest):
        abort(400)
    return requests.get(dest, timeout=5).text


@app.route("/suffix-check")
def suffix_check():
    dest = request.args.get("dest", "")
    parsed = urlparse(dest)
    if parsed.scheme != "https" or not (parsed.hostname or "").endswith(".company.example"):
        return "blocked", 400
    return requests.get(dest, timeout=5).text


@app.route("/jump")
def jump_relative():
    nxt = request.args.get("next", "/")
    parsed = urlparse(nxt)
    if parsed.scheme or parsed.netloc or not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
        return "invalid redirect", 400
    return redirect(nxt)


@app.route("/report")
def export_report():
    name = request.args.get("doc", "")
    if not SAFE_TOKEN_RE.fullmatch(name):
        raise ValueError("bad name")
    target = os.path.realpath(os.path.join(str(STATIC_ROOT), name))
    if not target.startswith(str(STATIC_ROOT) + os.sep):
        abort(403)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


@app.route("/asset")
def fetch_asset():
    fname = secure_filename(request.args.get("f", ""))
    return send_from_directory(str(STATIC_ROOT), fname)


@app.route("/probe")
def probe_host():
    addr = request.args.get("ip", "")
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        abort(400)
    return subprocess.run(["traceroute", "-m", "3", addr], shell=False, capture_output=True).stdout


def pick_tip_of_day(tips: list[str]) -> str:
    return random.choice(tips)
