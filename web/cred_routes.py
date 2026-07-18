from flask import Blueprint, render_template, request, session, jsonify

from auth_routes import login_required
from credentials import load_credentials, save_credentials

bp = Blueprint("creds", __name__)


@bp.route("/creds")
@login_required
def creds_page():
    return render_template("credentials.html", creds=load_credentials())


@bp.route("/api/credentials", methods=["GET", "POST"])
@login_required
def api_credentials():
    if request.method == "GET":
        return jsonify(load_credentials())

    data = request.get_json() or {}
    name = data.get("name", "").strip()
    if not name:
        return jsonify({"error": "name required"}), 400

    creds = load_credentials()
    existing = next((c for c in creds if c.get("name") == name), None)
    if existing:
        existing.update(data)
    else:
        creds.append(data)
    save_credentials(creds)
    return jsonify({"ok": True, "count": len(creds)})


@bp.route("/api/credentials/<name>", methods=["DELETE"])
@login_required
def api_credentials_delete(name):
    creds = [c for c in load_credentials() if c.get("name") != name]
    save_credentials(creds)
    return jsonify({"ok": True, "count": len(creds)})


@bp.route("/api/clear_passphrase", methods=["POST"])
@login_required
def api_clear_passphrase():
    data = request.get_json() or {}
    name = data.get("name", "")
    if not name:
        return jsonify({"ok": False, "error": "missing name"}), 400
    pp = session.get("passphrases", {})
    pp.pop(name, None)
    session["passphrases"] = pp
    return jsonify({"ok": True})
