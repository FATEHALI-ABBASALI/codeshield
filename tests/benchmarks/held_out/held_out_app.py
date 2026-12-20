"""Held-out Python fixture (created BEFORE any v3.0.0 rule changes — anti-overfitting)."""

import hashlib
import os
import pickle
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml
from flask import Flask, render_template, render_template_string, request
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

app = Flask(__name__)
API_SECRET_TOKEN = "xK9#mP2$vL8@nQ4!rT6&wZ1"
ALLOWED_DOMAINS = {"status.example.org"}
UPLOAD_ROOT = Path("/srv/uploads").resolve()


@app.route("/search")
def search():
    term = request.args.get("q", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    sql = "SELECT title FROM docs WHERE title = '%s'" % term
    return str(cur.execute(sql).fetchall())


@app.route("/banner")
def banner():
    msg = request.args.get("m", "")
    return Markup("<div class='banner'>" + msg + "</div>")


@app.route("/custom")
def custom_tmpl():
    body = request.form.get("body", "")
    return render_template_string(f"<section>{body}</section>")


@app.route("/exec")
def run_cmd():
    arg = request.values.get("arg", "")
    os.system("echo " + arg)
    return "ok"


@app.route("/download")
def download():
    fn = request.args.get("file", "")
    with open(f"/srv/uploads/{fn}", "r") as fp:
        return fp.read()


@app.route("/webhook")
def webhook():
    dest = request.args.get("dest", "")
    return requests.get(dest, timeout=3).text


@app.route("/safe_search")
def safe_search():
    term = request.args.get("q", "")
    with sqlite3.connect("app.db") as conn:
        return str(conn.execute("SELECT title FROM docs WHERE title = ?", (term,)).fetchall())


@app.route("/safe_banner")
def safe_banner():
    msg = request.args.get("m", "")
    return render_template("banner.html", msg=escape(msg))


@app.route("/safe_download")
def safe_download():
    fn = secure_filename(request.args.get("file", ""))
    target = (UPLOAD_ROOT / fn).resolve()
    if not target.is_relative_to(UPLOAD_ROOT):
        return "forbidden", 403
    return target.read_text(encoding="utf-8")


@app.route("/safe_webhook")
def safe_webhook():
    dest = request.args.get("dest", "")
    parsed = urlparse(dest)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_DOMAINS:
        return "blocked", 400
    return requests.get(dest, timeout=5).text


def safe_yaml(raw: str):
    return yaml.safe_load(raw)


def safe_subproc(target: str):
    return subprocess.run(["echo", target], shell=False, check=True)


def check_digest(blob: bytes) -> str:
    return hashlib.sha1(blob).hexdigest()


def load_blob():
    return pickle.loads(request.data)
