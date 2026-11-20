
from pathlib import Path

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from database.db import get_db, close_db, init_db
from authentication import registrar_usuario, autenticar_usuario


BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)


def create_app():

    app = Flask(__name__, instance_path=str(INSTANCE_DIR))

    # Clave para proteger las sesiones de Flask.
    # En producción debe guardarse en una variable de entorno.
    app.config["SECRET_KEY"] = "clave-temporal-cambiar-en-produccion"

    app.config["DATABASE"] = str(INSTANCE_DIR / "tracksecure.db")

    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    # -------------------------------------------------
    # Página principal
    # -------------------------------------------------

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

    # -------------------------------------------------
    # Registro de usuarios
    # -------------------------------------------------

    @app.route("/register", methods=["GET", "POST"])
    def register():

        if request.method == "POST":

            username = request.form.get("username", "")
            password = request.form.get("password", "")

            # El registro público siempre crea destinatarios.
            ok, mensaje = registrar_usuario(
                username,
                password,
                role="recipient"
            )

            if ok:
                flash(mensaje, "success")
                return redirect(url_for("login"))

            flash(mensaje, "error")

        return render_template("register.html")

    # -------------------------------------------------
    # Inicio de sesión
    # -------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():

        if request.method == "POST":

            username = request.form.get("username", "")
            password = request.form.get("password", "")

            usuario = autenticar_usuario(username, password)

            if usuario is not None:

                session.clear()

                session["user_id"] = usuario["id"]
                session["username"] = usuario["username"]
                session["role"] = usuario["role"]

                return redirect(url_for("dashboard"))

            flash("Usuario o contraseña incorrectos.", "error")

        return render_template("login.html")

    # -------------------------------------------------
    # Panel privado
    # -------------------------------------------------

    @app.route("/dashboard")
    def dashboard():

        if "user_id" not in session:
            flash("Debes iniciar sesión para acceder.", "error")
            return redirect(url_for("login"))

        return render_template(
            "dashboard.html",
            username=session["username"],
            role=session["role"]
        )

    # -------------------------------------------------
    # Cierre de sesión
    # -------------------------------------------------

    @app.route("/logout")
    def logout():

        session.clear()

        flash("Has cerrado sesión correctamente.", "success")

        return redirect(url_for("login"))

    # -------------------------------------------------
    # Comprobación de funcionamiento
    # -------------------------------------------------

    @app.route("/health")
    def health():

        return {
            "application": "TrackSecure",
            "status": "running",
            "database": "connected"
        }

    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
