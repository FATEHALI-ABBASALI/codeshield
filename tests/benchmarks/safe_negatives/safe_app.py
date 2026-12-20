"""Safe negative fixture — must trigger ZERO security findings."""

import os
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml
from flask import Flask, render_template, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
SECRET_KEY = os.environ["SECRET_KEY"]
ALLOWED_HOSTS = {"api.example.com"}
BASE_DIR = Path("/var/data").resolve()


def get_user():
    uid = request.args.get("id", "")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    return cur.execute("SELECT name FROM users WHERE id = ?", (uid,)).fetchall()


def load_yaml(raw_text: str):
    return yaml.safe_load(raw_text)


def run_safe_ping(host: str):
    return subprocess.run(["ping", "-c", "1", host], shell=False, check=True)


def read_safe_file():
    name = secure_filename(request.args.get("name", ""))
    target = (BASE_DIR / name).resolve()
    target.relative_to(BASE_DIR)
    return target.read_text(encoding="utf-8")


def fetch_allowlisted():
    url = request.args.get("url", "")
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        return "blocked", 400
    return requests.get(url, timeout=5).text


def safe_greet():
    name = request.args.get("name", "")
    return render_template("greet.html", name=name)
