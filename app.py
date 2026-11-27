from pathlib import Path
import secrets
import sqlite3
from datetime import datetime
import json
import os

from dotenv import load_dotenv

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

# Cargar el archivo .env ANTES de leer ninguna variable de entorno.
load_dotenv()

from database.db import get_db, close_db, init_db
from authentication import registrar_usuario, autenticar_usuario

from security.crypto import cifrar_texto, descifrar_texto
from security.integrity import generar_hmac, verificar_hmac
from security.signatures import (
    firmar_mensaje, verificar_firma, SIGNATURE_KEY_ID
)

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)


def create_app(test_config=None):

    app = Flask(__name__, instance_path=str(INSTANCE_DIR))

    # Clave secreta para proteger las sesiones de Flask.
    app.config["SECRET_KEY"] = os.environ.get(
        "TRACKSECURE_SECRET_KEY"
    )

    app.config["DATABASE"] = str(INSTANCE_DIR / "tracksecure.db")

    app.config.update(
        # Cookie de sesión: no accesible desde JavaScript
        SESSION_COOKIE_HTTPONLY=True,                   #cookie solo manda a http del usuario
        
        # no se envía en peticiones cruzadas. (SESSION_COOKIE_SECURE solo se activa cuando se implementa HTTPS.)
        SESSION_COOKIE_SAMESITE="Lax",
    )

    # Permitir configurar valores específicos durante los tests.
    if test_config is not None:
        app.config.update(test_config)

    # No permitir ejecutar la aplicación sin una clave secreta.
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError(
            "No se ha configurado TRACKSECURE_SECRET_KEY."
        )

    # ejecuta automáticamente close_db cuando Flask termina de usar el contexto (g) de aplicación
    app.teardown_appcontext(close_db)


    with app.app_context():
        init_db()

    # --------------------------------------------------------------------------------------------------------------------
    # Evitar que el navegador guarde páginas de TrackSecure en caché (así el botón "atrás" no las muestra tras cerrar sesión).
    # --------------------------------------------------------------------------------------------------------------------

    @app.after_request                      #función situada por debajo se ejecuta despues de procesar cada petición
    def no_cache(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    # -------------------------------------------------
    # Página principal: redirige al login o al panel
    # -------------------------------------------------

    @app.route("/")
    def index():

        if "user_id" in session:
            return redirect(url_for("dashboard"))

        return redirect(url_for("login"))

    # -------------------------------------------------
    # Registro de usuarios
    # -------------------------------------------------

    @app.route("/register", methods=["GET", "POST"])
    def register():

        # Si ya hay sesión iniciada, ir al panel.
        if "user_id" in session:
            return redirect(url_for("dashboard"))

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

        # Si ya hay sesión iniciada, ir al panel.
        if "user_id" in session:
            return redirect(url_for("dashboard"))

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

        # Las estadísticas globales solo las ve el personal.
        stats = None

        if session.get("role") in ("admin", "employee"):
            db = get_db()

            stats = {
                "users": db.execute(
                    "SELECT COUNT(*) FROM users"
                ).fetchone()[0],
                "packages": db.execute(
                    "SELECT COUNT(*) FROM packages"
                ).fetchone()[0],
                "events": db.execute(
                    "SELECT COUNT(*) FROM tracking_events"
                ).fetchone()[0],
            }

        return render_template(
            "dashboard.html",
            username=session["username"],
            role=session["role"],
            stats=stats
        )

    # -------------------------------------------------
    # Crear un paquete
    # -------------------------------------------------

    @app.route("/packages/create", methods=["GET", "POST"])
    def crear_paquete():

        # Comprobar que el usuario ha iniciado sesión.
        if "user_id" not in session:
            flash("Debes iniciar sesión para registrar paquetes.", "error")
            return redirect(url_for("login"))

        # Solo administradores y empleados pueden registrar paquetes.
        if session.get("role") not in ("admin", "employee"):
            flash("No tienes permiso para registrar paquetes.", "error")
            return redirect(url_for("dashboard"))

        if request.method == "POST":

            recipient_username = request.form.get(
                "recipient_username", ""
            ).strip().casefold()

            recipient_name = request.form.get(
                "recipient_name", ""
            ).strip()

            recipient_address = request.form.get(
                "recipient_address", ""
            ).strip()

            recipient_phone = request.form.get(
                "recipient_phone", ""
            ).strip()

            # Validar los campos obligatorios.
            if not recipient_username or not recipient_name or not recipient_address:
                flash(
                    "Todos los campos obligatorios deben completarse.",
                    "error"
                )
                return render_template("create_package.html")

            db = get_db()

            # Comprobar que existe una cuenta de destinatario.
            destinatario = db.execute(
                """
                SELECT id
                FROM users
                WHERE username = ? AND role = 'recipient'
                """,
                (recipient_username,)
            ).fetchone()

            if destinatario is None:
                flash(
                    "No existe una cuenta de destinatario con ese nombre de usuario.",
                    "error"
                )
                return render_template("create_package.html")

            # Generar un número de seguimiento único.
            tracking_number = "TS-" + secrets.token_hex(8).upper()

            # Cifrar los datos personales mediante AES-256-GCM.
            recipient_name_enc = cifrar_texto(
                recipient_name,
                f"package:{tracking_number}:recipient_name"
            )

            recipient_address_enc = cifrar_texto(
                recipient_address,
                f"package:{tracking_number}:recipient_address"
            )

            recipient_phone_enc = None

            if recipient_phone:
                recipient_phone_enc = cifrar_texto(
                    recipient_phone,
                    f"package:{tracking_number}:recipient_phone"
                )

            try:
                db.execute(
                    """
                    INSERT INTO packages (
                        tracking_number,
                        recipient_user_id,
                        recipient_name_enc,
                        recipient_address_enc,
                        recipient_phone_enc,
                        created_by
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tracking_number,
                        destinatario["id"],
                        recipient_name_enc,
                        recipient_address_enc,
                        recipient_phone_enc,
                        session["user_id"]
                    )
                )

                db.commit()

                flash(
                    f"Paquete registrado correctamente. "
                    f"Número de seguimiento: {tracking_number}",
                    "success"
                )

                return redirect(url_for("dashboard"))

            except sqlite3.IntegrityError:
                db.rollback()
                flash(
                    "No se ha podido registrar el paquete. "
                    "Comprueba los datos e inténtalo de nuevo.",
                    "error"
                )

        return render_template("create_package.html")

    # -------------------------------------------------
    # Consultar paquetes
    # -------------------------------------------------

    @app.route("/packages")
    def consultar_paquetes():

        # Comprobar que el usuario ha iniciado sesión.
        if "user_id" not in session:
            flash("Debes iniciar sesión para consultar paquetes.", "error")
            return redirect(url_for("login"))

        db = get_db()

        # Los empleados y administradores pueden consultar todos los paquetes.
        if session.get("role") in ("admin", "employee"):

            paquetes = db.execute(
                """
                SELECT *
                FROM packages
                ORDER BY created_at DESC
                """
            ).fetchall()

        # Los destinatarios solo pueden consultar sus propios paquetes.
        elif session.get("role") == "recipient":

            paquetes = db.execute(
                """
                SELECT *
                FROM packages
                WHERE recipient_user_id = ?
                ORDER BY created_at DESC
                """,
                (session["user_id"],)
            ).fetchall()

        else:
            flash("No tienes permiso para consultar paquetes.", "error")
            return redirect(url_for("dashboard"))

        paquetes_descifrados = []

        for paquete in paquetes:

            try:
                tracking_number = paquete["tracking_number"]

                nombre = descifrar_texto(
                    paquete["recipient_name_enc"],
                    f"package:{tracking_number}:recipient_name"
                )

                direccion = descifrar_texto(
                    paquete["recipient_address_enc"],
                    f"package:{tracking_number}:recipient_address"
                )

                telefono = None

                if paquete["recipient_phone_enc"]:
                    telefono = descifrar_texto(
                        paquete["recipient_phone_enc"],
                        f"package:{tracking_number}:recipient_phone"
                    )

                paquetes_descifrados.append({
                    "id": paquete["id"],
                    "tracking_number": tracking_number,
                    "recipient_name": nombre,
                    "recipient_address": direccion,
                    "recipient_phone": telefono,
                    "status": paquete["status"],
                    "created_at": paquete["created_at"]
                })

            except ValueError:
                flash(
                    f"No se pudieron verificar los datos del paquete "
                    f"{paquete['tracking_number']}.",
                    "error"
                )

        return render_template(
            "packages.html",
            paquetes=paquetes_descifrados,
            role=session["role"]
        )

    # -------------------------------------------------
    # Actualizar el seguimiento de un paquete
    # -------------------------------------------------

    @app.route("/packages/<int:package_id>/update", methods=["GET", "POST"])
    def actualizar_seguimiento(package_id):

        # Comprobar que el usuario ha iniciado sesión.
        if "user_id" not in session:
            flash("Debes iniciar sesión.", "error")
            return redirect(url_for("login"))

        # Solo empleados y administradores pueden actualizar paquetes.
        if session.get("role") not in ("admin", "employee"):
            flash("No tienes permiso para actualizar paquetes.", "error")
            return redirect(url_for("dashboard"))

        db = get_db()

        # Comprobar que el paquete existe.
        paquete = db.execute(
            """
            SELECT id, tracking_number
            FROM packages
            WHERE id = ?
            """,
            (package_id,)
        ).fetchone()

        if paquete is None:
            flash("El paquete no existe.", "error")
            return redirect(url_for("consultar_paquetes"))

        if request.method == "POST":

            # Obtener los datos del formulario.
            status = request.form.get("status", "").strip()
            location = request.form.get("location", "").strip()
            description = request.form.get("description", "").strip()

            estados_validos = (
                "registered",
                "picked_up",
                "in_transit",
                "out_for_delivery",
                "delivered",
                "incident"
            )

            # Validar los datos.
            if status not in estados_validos:
                flash("El estado seleccionado no es válido.", "error")
                return render_template(
                    "update_package.html",
                    paquete=paquete
                )

            if not location or not description:
                flash(
                    "La ubicación y la descripción son obligatorias.",
                    "error"
                )
                return render_template(
                    "update_package.html",
                    paquete=paquete
                )

            # Obtener información del evento.
            user_id = session["user_id"]
            created_at = datetime.now().astimezone().isoformat(
                timespec="seconds"
            )

            try:
                # Insertar primero el evento para obtener su ID.
                cursor = db.execute(
                    """
                    INSERT INTO tracking_events (
                        package_id,
                        status,
                        created_by,
                        created_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        package_id,
                        status,
                        user_id,
                        created_at
                    )
                )

                event_id = cursor.lastrowid

                # Cifrar ubicación y descripción.
                location_enc = cifrar_texto(
                    location,
                    f"event:{event_id}:location"
                )

                description_enc = cifrar_texto(
                    description,
                    f"event:{event_id}:description"
                )

                # Construir el mensaje canónico del evento.
                mensaje_evento = {
                    "event_id": event_id,
                    "package_tracking_number": paquete["tracking_number"],
                    "status": status,
                    "location": location,
                    "description": description,
                    "created_by": user_id,
                    "created_at": created_at
                }

                mensaje_bytes = json.dumps(
                    mensaje_evento,
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":")
                ).encode("utf-8")

                # Generar HMAC-SHA256.
                etiqueta_hmac = generar_hmac(mensaje_bytes)

                # Generar firma digital RSA-PSS.
                firma = firmar_mensaje(mensaje_bytes)

                # Guardar los datos protegidos del evento.
                db.execute(
                    """
                    UPDATE tracking_events
                    SET location_enc = ?,
                        description_enc = ?,
                        hmac_tag = ?,
                        digital_signature = ?,
                        signature_key_id = ?
                    WHERE id = ?
                    """,
                    (
                        location_enc,
                        description_enc,
                        etiqueta_hmac,
                        firma,
                        SIGNATURE_KEY_ID,
                        event_id
                    )
                )

                # Actualizar el estado actual del paquete.
                db.execute(
                    """
                    UPDATE packages
                    SET status = ?
                    WHERE id = ?
                    """,
                    (status, package_id)
                )

                db.commit()

                flash(
                    "El seguimiento del paquete se ha actualizado correctamente.",
                    "success"
                )

                return redirect(url_for("consultar_paquetes"))

            except Exception:
                db.rollback()
                app.logger.exception(
                    "Error al actualizar el seguimiento del paquete."
                )
                flash(
                    "No se ha podido actualizar el seguimiento.",
                    "error"
                )

        return render_template(
            "update_package.html",
            paquete=paquete
        )

    # -------------------------------------------------
    # Consultar y verificar el historial de un paquete
    # -------------------------------------------------

    @app.route("/packages/<int:package_id>/history")
    def historial_paquete(package_id):

        # Comprobar que el usuario ha iniciado sesión.
        if "user_id" not in session:
            flash("Debes iniciar sesión para consultar el seguimiento.", "error")
            return redirect(url_for("login"))

        db = get_db()

        # Obtener el paquete.
        paquete = db.execute(
            """
            SELECT id, tracking_number, recipient_user_id
            FROM packages
            WHERE id = ?
            """,
            (package_id,)
        ).fetchone()

        if paquete is None:
            flash("El paquete no existe.", "error")
            return redirect(url_for("consultar_paquetes"))

        # Comprobar los permisos de acceso.
        role = session.get("role")

        if role not in ("admin", "employee", "recipient"):
            flash("No tienes permiso para consultar este paquete.", "error")
            return redirect(url_for("dashboard"))

        # Los destinatarios solo pueden consultar sus propios paquetes.
        if role == "recipient" and paquete["recipient_user_id"] != session["user_id"]:
            flash("No tienes permiso para consultar este paquete.", "error")
            return redirect(url_for("consultar_paquetes"))

        # Recuperar los eventos del paquete.
        eventos = db.execute(
            """
            SELECT
                id,
                status,
                location_enc,
                description_enc,
                created_by,
                created_at,
                hmac_tag,
                digital_signature,
                signature_key_id
            FROM tracking_events
            WHERE package_id = ?
            ORDER BY created_at ASC, id ASC
            """,
            (package_id,)
        ).fetchall()

        historial = []

        for evento in eventos:

            # Valores por defecto: el evento no está verificado.
            ubicacion = None
            descripcion = None
            hmac_valido = False
            firma_valida = False
            descifrado_correcto = False

            try:
                # Descifrar ubicación y descripción.
                ubicacion = descifrar_texto(
                    evento["location_enc"],
                    f"event:{evento['id']}:location"
                )

                descripcion = descifrar_texto(
                    evento["description_enc"],
                    f"event:{evento['id']}:description"
                )

                descifrado_correcto = True

                # Reconstruir exactamente el mensaje original.
                mensaje_evento = {
                    "event_id": evento["id"],
                    "package_tracking_number": paquete["tracking_number"],
                    "status": evento["status"],
                    "location": ubicacion,
                    "description": descripcion,
                    "created_by": evento["created_by"],
                    "created_at": evento["created_at"]
                }

                mensaje_bytes = json.dumps(
                    mensaje_evento,
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":")
                ).encode("utf-8")

                # Verificar HMAC-SHA256.
                if evento["hmac_tag"] is not None:
                    hmac_valido = verificar_hmac(
                        mensaje_bytes,
                        evento["hmac_tag"]
                    )

                # Comprobar que se utiliza una clave de firma conocida.
                clave_reconocida = (
                    evento["signature_key_id"] == SIGNATURE_KEY_ID
                )

                # Verificar la firma digital RSA-PSS.
                if clave_reconocida and evento["digital_signature"] is not None:
                    firma_valida = verificar_firma(
                        mensaje_bytes,
                        evento["digital_signature"]
                    )

            except (ValueError, TypeError):
                app.logger.warning(
                    "No se pudo verificar el evento %s del paquete %s.",
                    evento["id"],
                    paquete["tracking_number"]
                )

            # Guardar los resultados de la verificación.
            historial.append({
                "id": evento["id"],
                "status": evento["status"],
                "location": ubicacion,
                "description": descripcion,
                "created_at": evento["created_at"],
                "descifrado_correcto": descifrado_correcto,
                "hmac_valido": hmac_valido,
                "firma_valida": firma_valida
            })

        return render_template(
            "history.html",
            paquete=paquete,
            historial=historial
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


if __name__ == "__main__":
    app = create_app()

    # El modo debug solo se activa si se pide explícitamente:
    #   set FLASK_DEBUG=1
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=os.environ.get("FLASK_DEBUG") == "1"
    )