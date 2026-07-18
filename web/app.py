import redis as redis_lib
from flask import Flask, jsonify
from flask_session import Session

import config
from auth_routes import bp as auth_bp
from cred_routes import bp as creds_bp
from vps_routes import bp as vps_bp


def create_app():
    app = Flask(__name__, template_folder="templates")
    app.secret_key = config.SECRET_KEY

    if config.REDIS_URL:
        app.config["SESSION_TYPE"] = "redis"
        app.config["SESSION_REDIS"] = redis_lib.from_url(config.REDIS_URL)
        app.config["SESSION_PERMANENT"] = False
        Session(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(creds_bp)
    app.register_blueprint(vps_bp)

    @app.errorhandler(404)
    def not_found(_e):
        return jsonify({"ok": False, "error": "not found"}), 404

    @app.errorhandler(500)
    def internal_error(_e):
        return jsonify({"ok": False, "error": "internal server error", "details": str(_e)}), 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
