
from pathlib import Path

from flask import Flask, render_template, jsonify

from database.db import get_db, close_db, init_db


BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"

INSTANCE_DIR.mkdir(exist_ok=True)


def create_app():
    app = Flask(__name__, instance_path=str(INSTANCE_DIR))

    # Configuración de la base de datos.
    app.config["DATABASE"] = str(
        INSTANCE_DIR / "tracksecure.db"
    )

    # Cerrar conexiones al finalizar cada petición.
    app.teardown_appcontext(close_db)

    # Inicializar la base de datos.
    with app.app_context():
        init_db()

    @app.route("/")
    def index():
        db = get_db()

        users = db.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        packages = db.execute(
            "SELECT COUNT(*) FROM packages"
        ).fetchone()[0]

        events = db.execute(
            "SELECT COUNT(*) FROM tracking_events"
        ).fetchone()[0]

        return render_template(
            "index.html",
            users=users,
            packages=packages,
            events=events
        )

    @app.route("/health")
    def health():
        return jsonify({
            "application": "TrackSecure",
            "status": "running",
            "database": "connected"
        })

    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
