"""Deliberately vulnerable Flask regression fixture (9 known issues). DO NOT DEPLOY."""

import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, render_template_string, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "super-secret-hardcoded-key-12345"  # line 13: hardcoded secret (High)


@app.route("/user")
def get_user():
    uid = request.args.get("id", "")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    # pad
    # pad
    # pad
    # pad
    # pad
    rows = cur.execute(f"SELECT name FROM users WHERE id = '{uid}'").fetchall()  # line 26: SQLi (High)
    return str(rows)


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    # pad
    template = (
        "<h1>Hello " + name + "</h1>"
    )
    return render_template_string(template)  # line 37 -> keep line 34-36 below


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    cmd = "ping -c 1 " + host
    out = subprocess.check_output(cmd, shell=True)  # line 44: Command injection (Critical)
    return out


@app.route("/file")
def read_file():
    filename = request.args.get("name", "")
    path = os.path.join("/var/data", filename)
    with open(path, "r") as fh:  # line 52: Path traversal (High)
        return fh.read()


@app.route("/load", methods=["POST"])
def load_data():
    raw = request.data
    obj = pickle.loads(raw)  # line 59: Unsafe deserialization (Critical)
    return str(obj)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # line 64: Weak password hash (High)


@app.route("/fetch")
def fetch_url():
    url = request.args.get("url", "")
    resp = requests.get(url)  # line 70: SSRF (High) + missing timeout note (Low)
    return resp.text


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)  # line 75: Debug mode exposed (High)
