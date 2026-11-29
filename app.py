from pathlib import Path
import sqlite3
from datetime import datetime
import json
import os
import hmac
import secrets

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)



from database.db import get_db, close_db, init_db
from security.authentication import registrar_usuario, autenticar_usuario, normalizar_usuario

from security.crypto import cifrar_texto, descifrar_texto
from security.integrity import generar_hmac, verificar_hmac
from security.signatures import (
    firmar_mensaje, verificar_firma, SIGNATURE_KEY_ID
)
from security.rate_limit import (
    esta_bloqueado, registrar_intento_fallido,
    limpiar_intentos, security_logger, sanitizar_log
)

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)


def create_app(test_config=None):

    app = Flask(__name__, instance_path=str(INSTANCE_DIR))

    # Clave secreta para proteger las sesiones de Flask.
    SECRET_KEY_PATH = INSTANCE_DIR/"claves_privadas"/ "tracksecure.key"

    if SECRET_KEY_PATH.exists():
        app.config["SECRET_KEY"] = SECRET_KEY_PATH.read_bytes()
    else:
        raise RuntimeError("No se ha encontrado la clave secreta de Flask.")

    app.config["DATABASE"] = str(INSTANCE_DIR / "tracksecure.db")

    # Cookie de sesión: no accesible desde JavaScript y no se envía
    # en peticiones cruzadas. (SESSION_COOKIE_SECURE se activaría
    # únicamente al desplegar con HTTPS.)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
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

    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    # -------------------------------------------------
    # Evitar que el navegador guarde páginas privadas en caché
    # (así el botón "atrás" no las muestra tras cerrar sesión).
    # -------------------------------------------------

    @app.after_request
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
    #GET: al entrar la pag ve el formulario
    #POST: pulsa el botón "Registrarse" y envía sus datos

    @app.route("/register", methods=["GET", "POST"])

    def register():

        # Si ya hay sesión iniciada, ir al panel.
        if "user_id" in session:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            #Al enviar formulario, extrae los campos y username y password
            username = request.form.get("username", "")
            password = request.form.get("password", "")

            # bool, mensaje_correcto o falso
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
        if "user_id" in session:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username_raw = request.form.get("username", "")
            password = request.form.get("password", "")
            username = normalizar_usuario(username_raw)
            ip_cliente = request.remote_addr or "unknown"

            db = get_db()

            if esta_bloqueado(db, username, ip_cliente):
                security_logger.warning(
                    "LOGIN_BLOCKED user='%s' ip='%s'",
                    sanitizar_log(username),
                    sanitizar_log(ip_cliente),
                )
                flash(
                    "Demasiados intentos fallidos. Espera 15 minutos antes de volver a intentarlo.",
                    "error"
                )
                return render_template("login.html"), 429

            usuario = autenticar_usuario(username, password)

            if usuario is not None:
                limpiar_intentos(db, username, ip_cliente)
                session.clear()
                session["user_id"] = usuario["id"]
                session["username"] = usuario["username"]
                session["role"] = usuario["role"]

                security_logger.info(
                    "LOGIN_SUCCESS user='%s' role='%s' ip='%s'",
                    sanitizar_log(usuario["username"]),
                    sanitizar_log(usuario["role"]),
                    sanitizar_log(ip_cliente),
                )
                return redirect(url_for("dashboard"))

            registrar_intento_fallido(db, username, ip_cliente)
            flash("Usuario o contraseña incorrectos.", "error")

        return render_template("login.html")
    # -------------------------------------------------
    # Panel privado
    # -------------------------------------------------

    @app.route("/dashboard")
    def dashboard():
        #si no está inicializado salta error
        if "user_id" not in session:
            flash("Debes iniciar sesión para acceder.", "error")
            return redirect(url_for("login"))

        # Las estadísticas globales solo las ve el personal.
        stats = None
        """stats = {
            "users": 15,     # Total de usuarios registrados en la tabla 'users'
            "packages": 42,  # Total de paquetes creados en la tabla 'packages'
            "events": 128    # Total de actualizaciones en 'tracking_events'
        }"""

        #si es admi o empleado
        if session.get("role") in ("admin", "employee"):
            db = get_db() #establece conexión y conecta a usuario

            stats = {
                "users": db.execute(
                    "SELECT COUNT(*) FROM users" #num usuario total
                ).fetchone()[0],
                "packages": db.execute(
                    "SELECT COUNT(*) FROM packages" #num paq total
                ).fetchone()[0],
                "events": db.execute(
                    "SELECT COUNT(*) FROM tracking_events" #num seguimiento
                ).fetchone()[0],
            }

        return render_template(
            "dashboard.html",
            username=session["username"],
            role=session["role"],
            stats=stats
        )  #la pag que sale en dashboard será nombre del usuario su role, y stats

    # -------------------------------------------------
    # Crear empleado
    # -------------------------------------------------
    # --- Protección CSRF ligera para formularios POST ---
    #decorador de Flask que hace que ejecute esta función antes de
    # procesar cualquier petición que llegue a la aplicación
    @app.before_request
    def verificar_csrf():
        if "csrf_token" not in session:
            # crea crsf_token, ssesion guarda el token
            #se guarda tener una referncia del token original para comprobar
            # que posteriormente si el formulario enviado contiene el mismo token
            #a petición salió  de un formulario de TrackSecure y no de una página externa maliciosa.
            session["csrf_token"] = secrets.token_hex(32)
        #si la petición es post
        if request.method == "POST":
            #recupera el token guardado
            token_sesion = session.get("csrf_token", "")
            #obtiene el token dentro del formulario
            token_form = request.form.get("csrf_token", "")
            if not token_sesion or not hmac.compare_digest(token_sesion, token_form):
                flash("Sesión caducada o petición no válida. Inténtalo de nuevo.", "error")
                return redirect(request.url)

    @app.context_processor
    #permite utilizar token directamente desde las plantillas HTML
    def inyectar_csrf():
        return {"csrf_token": session.get("csrf_token", "")}

    # --- Ruta exclusiva para que el admin registre empleados ---
    @app.route("/admin/employees/create", methods=["GET", "POST"])
    def crear_empleado():
        if "user_id" not in session:
            flash("Debes iniciar sesión para acceder.", "error")
            return redirect(url_for("login"))

        # Verificación estricta en el servidor (nunca confiar solo en ocultar el botón)
        if session.get("role") != "admin":
            security_logger.warning(
                "UNAUTHORIZED_EMPLOYEE_CREATE user='%s' role='%s' ip='%s'",
                sanitizar_log(session.get("username", "")), #santizar_log limpia los datos
                sanitizar_log(session.get("role", "")),
                sanitizar_log(request.remote_addr or "unknown"),
            )
            flash("No tienes permiso para registrar empleados.", "error")
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")

            # El rol 'employee' se fija aquí; nunca se lee desde el formulario
            ok, mensaje = registrar_usuario(
                username,
                password,
                role="employee"
            )

            if ok:
                security_logger.info(
                    "EMPLOYEE_CREATED new_user='%s' by_admin='%s' ip='%s'",
                    sanitizar_log(normalizar_usuario(username)),
                    sanitizar_log(session["username"]),
                    sanitizar_log(request.remote_addr or "unknown"),
                )
                flash("Empleado registrado correctamente.", "success")
                return redirect(url_for("dashboard"))

            flash(mensaje, "error")

        return render_template("create_employee.html")
    # -------------------------------------------------
    # Crear un paquete
    # -------------------------------------------------
    def calcular_hmac_paquete(
            package_id,
            tracking_number,
            recipient_user_id,
            recipient_name_enc,
            recipient_address_enc,
            recipient_phone_enc,
            status,
            created_by,
            created_at,
    ):
        """Calcula el HMAC-SHA256 sobre todos los campos de una fila de packages."""
        datos_paquete = {
            "id": package_id,
            "tracking_number": tracking_number,
            "recipient_user_id": recipient_user_id,
            "recipient_name_enc": bytes(recipient_name_enc).hex(),
            "recipient_address_enc": bytes(recipient_address_enc).hex(),
            "recipient_phone_enc": (
                bytes(recipient_phone_enc).hex()
                if recipient_phone_enc is not None
                else None
            ),
            "status": status,
            "created_by": created_by,
            "created_at": created_at,
        }

        mensaje_bytes = json.dumps(
            datos_paquete,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

        return generar_hmac(mensaje_bytes)

    def verificar_integridad_paquete(paquete):
        """Devuelve True si la fila de packages no ha sido alterada en la BD."""
        if not paquete or not paquete["row_hmac"]:
            return False

        hmac_esperado = calcular_hmac_paquete(
            package_id=paquete["id"],
            tracking_number=paquete["tracking_number"],
            recipient_user_id=paquete["recipient_user_id"],
            recipient_name_enc=paquete["recipient_name_enc"],
            recipient_address_enc=paquete["recipient_address_enc"],
            recipient_phone_enc=paquete["recipient_phone_enc"],
            status=paquete["status"],
            created_by=paquete["created_by"],
            created_at=paquete["created_at"],
        )

        return hmac.compare_digest(bytes(paquete["row_hmac"]), hmac_esperado)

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

        # Rellenar información del paquete
        if request.method == "POST":
            # Obtiene el nombre de cuenta del destinatario
            recipient_username = request.form.get(
                "recipient_username", ""
            ).strip().casefold()
            # Obtiene el nombre real del destinatario
            recipient_name = request.form.get(
                "recipient_name", ""
            ).strip()
            # Dirección del destinatario
            recipient_address = request.form.get(
                "recipient_address", ""
            ).strip()
            # Teléfono del destinatario (opcional)
            recipient_phone = request.form.get(
                "recipient_phone", ""
            ).strip()

            # Requerir los campos obligatorios.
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

            # Cifrar los datos personales del destinatario mediante AES-256-GCM.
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
                # Obtener el próximo ID de packages antes de insertar para incluirlo en el HMAC.
                fila_seq = db.execute(
                    "SELECT seq FROM sqlite_sequence WHERE name = 'packages'"
                ).fetchone()
                ultimo_seq = fila_seq["seq"] if fila_seq else 0
                max_actual = db.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM packages"
                ).fetchone()[0]
                package_id = max(ultimo_seq, max_actual) + 1

                status_inicial = "registered"
                created_by = session["user_id"]
                created_at = datetime.now().astimezone().isoformat(
                    timespec="seconds"
                )

                # Calcular la etiqueta HMAC-SHA256 de toda la fila.
                row_hmac = calcular_hmac_paquete(
                    package_id=package_id,
                    tracking_number=tracking_number,
                    recipient_user_id=destinatario["id"],
                    recipient_name_enc=recipient_name_enc,
                    recipient_address_enc=recipient_address_enc,
                    recipient_phone_enc=recipient_phone_enc,
                    status=status_inicial,
                    created_by=created_by,
                    created_at=created_at,
                )

                db.execute(
                    """
                    INSERT INTO packages (
                        id,
                        tracking_number,
                        recipient_user_id,
                        recipient_name_enc,
                        recipient_address_enc,
                        recipient_phone_enc,
                        status,
                        created_by,
                        created_at,
                        row_hmac
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        package_id,
                        tracking_number,
                        destinatario["id"],
                        recipient_name_enc,
                        recipient_address_enc,
                        recipient_phone_enc,
                        status_inicial,
                        created_by,
                        created_at,
                        row_hmac,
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

        if "user_id" not in session:
            flash("Debes iniciar sesión para consultar paquetes.", "error")
            return redirect(url_for("login"))

        db = get_db()
        role = session.get("role")

        # 1. Admin: ve TODOS los paquetes
        if role == "admin":
            paquetes = db.execute(
                """
                SELECT *
                FROM packages
                ORDER BY created_at DESC
                """
            ).fetchall()

        # 2. Employee: ve SOLO los paquetes creados por él
        elif role == "employee":
            paquetes = db.execute(
                """
                SELECT *
                FROM packages
                WHERE created_by = ?
                ORDER BY created_at DESC
                """,
                (session["user_id"],)
            ).fetchall()

        # 3. Recipient: ve SOLO los paquetes dirigidos a él
        elif role == "recipient":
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

        # descifrará el paquete
        for paquete in paquetes:
            tracking_number = paquete["tracking_number"]

            # Comprobar que la fila de packages no ha sido alterada en la BD.
            if not verificar_integridad_paquete(paquete):
                security_logger.critical(
                    "TAMPERING_DETECTED table='packages' package_id=%s",
                    paquete["id"]
                )
                flash(
                    f"Alerta de seguridad: se ha detectado una alteración en los datos del paquete {tracking_number}.",
                    "error"
                )
                continue

            try:
                # descifro el paquete
                nombre = descifrar_texto(
                    paquete["recipient_name_enc"],
                    f"package:{tracking_number}:recipient_name"
                )
                # descifra direcc
                direccion = descifrar_texto(
                    paquete["recipient_address_enc"],
                    f"package:{tracking_number}:recipient_address"
                )

                telefono = None
                # si existe telf descifro
                if paquete["recipient_phone_enc"]:
                    telefono = descifrar_texto(
                        paquete["recipient_phone_enc"],
                        f"package:{tracking_number}:recipient_phone"
                    )
                # añado a la lista de descifrado
                paquetes_descifrados.append({
                    "id": paquete["id"],
                    "tracking_number": tracking_number,
                    "recipient_name": nombre,
                    "recipient_address": direccion,
                    "recipient_phone": telefono,
                    "status": paquete["status"],
                    "created_at": paquete["created_at"]
                })
            # hubiera error, salta value error
            except ValueError:
                flash(
                    f"No se pudieron verificar los datos del paquete "
                    f"{tracking_number}.",
                    "error"
                )
        # entra a la pag de los paquetes y muestra los paquetes con datos descifrados y el role del usuario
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

        if "user_id" not in session:
            flash("Debes iniciar sesión.", "error")
            return redirect(url_for("login"))

        role = session.get("role")
        if role not in ("admin", "employee"):
            flash("No tienes permiso para actualizar paquetes.", "error")
            return redirect(url_for("dashboard"))

        db = get_db()

        # Cargamos todas las columnas para poder verificar y recalcular row_hmac.
        paquete = db.execute(
            """
            SELECT *
            FROM packages
            WHERE id = ?
            """,
            (package_id,)
        ).fetchone()

        if paquete is None:
            flash("El paquete no existe.", "error")
            return redirect(url_for("consultar_paquetes"))

        # Comprobar que la fila de packages no ha sido manipulada en la base de datos.
        if not verificar_integridad_paquete(paquete):
            security_logger.critical(
                "TAMPERING_DETECTED table='packages' package_id=%s",
                package_id
            )
            flash(
                "Alerta de seguridad: se ha detectado una alteración en los datos del paquete.",
                "error"
            )
            return redirect(url_for("consultar_paquetes"))

        if role == "employee" and paquete["created_by"] != session["user_id"]:
            flash("No tienes permiso para actualizar este paquete.", "error")
            return redirect(url_for("consultar_paquetes"))

        if request.method == "POST":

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

            user_id = session["user_id"]
            created_at = datetime.now().astimezone().isoformat(
                timespec="seconds"
            )

            try:
                # Obtener el próximo ID de tracking_events antes de insertar
                # para cifrar, autenticar y firmar sin necesitar un UPDATE posterior.
                fila_seq = db.execute(
                    # consulta el último id guardado con sqlite_sequence
                    "SELECT seq FROM sqlite_sequence WHERE name = 'tracking_events'"
                ).fetchone()
                # si contiene un resultado, obtiene el valor seq
                ultimo_seq = fila_seq["seq"] if fila_seq else 0
                # obtiene el id max que existe realmente
                # Coalesce devuleve el primer valor que no sea Null
                # Max(id) devuleve el valor más alto de la columna id
                max_actual = db.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM tracking_events"
                ).fetchone()[0]
                event_id = max(ultimo_seq, max_actual) + 1

                # Cifrar ubicación y descripción con AES-256-GCM.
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
                    "package_id": package_id,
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

                # Generar HMAC-SHA256 y firma digital RSA-PSS antes del INSERT.
                etiqueta_hmac = generar_hmac(mensaje_bytes)
                firma = firmar_mensaje(mensaje_bytes)

                # Insertar el evento completo e inmutable en una sola operación.
                db.execute(
                    """
                    INSERT INTO tracking_events (
                        id,
                        package_id,
                        status,
                        location_enc,
                        description_enc,
                        created_by,
                        created_at,
                        hmac_tag,
                        digital_signature,
                        signature_key_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        package_id,
                        status,
                        location_enc,
                        description_enc,
                        user_id,
                        created_at,
                        etiqueta_hmac,
                        firma,
                        SIGNATURE_KEY_ID
                    )
                )

                # Recalcular la etiqueta HMAC de la fila de packages con el nuevo estado.
                nuevo_row_hmac = calcular_hmac_paquete(
                    package_id=paquete["id"],
                    tracking_number=paquete["tracking_number"],
                    recipient_user_id=paquete["recipient_user_id"],
                    recipient_name_enc=paquete["recipient_name_enc"],
                    recipient_address_enc=paquete["recipient_address_enc"],
                    recipient_phone_enc=paquete["recipient_phone_enc"],
                    status=status,
                    created_by=paquete["created_by"],
                    created_at=paquete["created_at"],
                )

                # Actualizar el estado y su etiqueta HMAC en packages.
                db.execute(
                    """
                    UPDATE packages
                    SET status = ?,
                        row_hmac = ?
                    WHERE id = ?
                    """,
                    (status, nuevo_row_hmac, package_id)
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

        if "user_id" not in session:
            flash("Debes iniciar sesión para consultar el seguimiento.", "error")
            return redirect(url_for("login"))

        db = get_db()

        # Incluimos todas las columnas para poder verificar row_hmac y status
        paquete = db.execute(
            """
            SELECT *
            FROM packages
            WHERE id = ?
            """,
            (package_id,)
        ).fetchone()

        if paquete is None:
            flash("El paquete no existe.", "error")
            return redirect(url_for("consultar_paquetes"))

        role = session.get("role")

        if role not in ("admin", "employee", "recipient"):
            flash("No tienes permiso para consultar este paquete.", "error")
            return redirect(url_for("dashboard"))

        # Los empleados solo ven el historial de los paquetes que crearon
        if role == "employee" and paquete["created_by"] != session["user_id"]:
            flash("No tienes permiso para consultar este paquete.", "error")
            return redirect(url_for("consultar_paquetes"))

        # Los destinatarios solo ven sus propios paquetes
        if role == "recipient" and paquete["recipient_user_id"] != session["user_id"]:
            flash("No tienes permiso para consultar este paquete.", "error")
            return redirect(url_for("consultar_paquetes"))

        # Comprobar que la fila de packages no ha sido manipulada en la base de datos.
        if not verificar_integridad_paquete(paquete):
            security_logger.critical(
                "TAMPERING_DETECTED table='packages' package_id=%s",
                package_id
            )
            flash(
                "Alerta de seguridad: se ha detectado una alteración en los datos del paquete.",
                "error"
            )

        # Recuperar los eventos del paquete.
        # extraigo todos los eventos del paquete_id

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
                    "package_id": paquete["id"],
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
                # Alerta
                clave_reconocida = (
                        evento["signature_key_id"] == SIGNATURE_KEY_ID
                )

                # Verificar la firma digital RSA-PSS.
                if clave_reconocida and evento["digital_signature"] is not None:
                    # comrueba que ningun dato del evento fue alterado desde que se creó y que solo el servidor con
                    # clave privada pudo emitir este registro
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

        # Comprobación cruzada entre packages.status y el último evento registrado.
        estado_esperado = historial[-1]["status"] if historial else "registered"
        if paquete["status"] != estado_esperado:
            security_logger.critical(
                "TAMPERING_DETECTED state_mismatch package_id=%s db_status='%s' expected='%s'",
                package_id,
                paquete["status"],
                estado_esperado
            )
            flash(
                "Alerta de seguridad: el estado del paquete no coincide con su historial firmado.",
                "error"
            )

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