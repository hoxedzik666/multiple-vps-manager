import functools

from flask import Blueprint, render_template, request, session, redirect, url_for, jsonify

from config import USERS

bp = Blueprint("auth", __name__)


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("auth.login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("vps.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if USERS.get(username) == password and password:
            session["user"] = username
            next_url = request.args.get("next") or url_for("vps.index")
            return redirect(next_url)
        return render_template("login.html", error="Invalid username or password")
    return render_template("login.html")


@bp.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json() or {}
    username = data.get("username", "")
    password = data.get("password", "")
    if USERS.get(username) == password and password:
        session["user"] = username
        return jsonify({"ok": True, "user": username})
    return jsonify({"ok": False, "error": "Invalid credentials"}), 401


@bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
