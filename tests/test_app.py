import pytest

from app import create_app
from database.db import get_db
from security.authentication import registrar_usuario


@pytest.fixture
def app(tmp_path):
    """Crea una aplicación con una base de datos temporal."""

    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "clave-segura-para-tests",
        "DATABASE": str(tmp_path / "test.db")
    })

    with app.app_context():
        registrar_usuario(
            "empleado_test",
            "Empleado123A",
            role="employee"
        )

        registrar_usuario(
            "destinatario_test",
            "Destinatario123A",
            role="recipient"
        )

        registrar_usuario(
            "otro_destinatario",
            "Destinatario456B",
            role="recipient"
        )

    yield app


@pytest.fixture
def client(app):
    return app.test_client()


def post_con_csrf(client, url, data=None, **kwargs):
    """Asegura un csrf_token en la sesión del cliente y lo incluye en el POST."""
    with client.session_transaction() as sess:
        token = sess.get("csrf_token")

    if not token:
        client.get("/login")
        with client.session_transaction() as sess:
            token = sess["csrf_token"]

    datos_envio = dict(data or {})
    datos_envio.setdefault("csrf_token", token)
    return client.post(url, data=datos_envio, **kwargs)


def iniciar_sesion(client, username, password):
    return post_con_csrf(
        client,
        "/login",
        data={
            "username": username,
            "password": password
        },
        follow_redirects=True
    )


def crear_paquete(client, app):
    """Crea un paquete mediante la cuenta de empleado."""

    iniciar_sesion(
        client,
        "empleado_test",
        "Empleado123A"
    )

    response = post_con_csrf(
        client,
        "/packages/create",
        data={
            "recipient_username": "destinatario_test",
            "recipient_name": "Juan García",
            "recipient_address": "Calle Mayor 10, Madrid",
            "recipient_phone": "600123456"
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    with app.app_context():
        db = get_db()
        paquete = db.execute(
            "SELECT id, tracking_number FROM packages"
        ).fetchone()

        return paquete["id"], paquete["tracking_number"]


def test_dashboard_requiere_inicio_sesion(client):
    response = client.get("/dashboard")

    assert response.status_code == 302
    assert "/login" in response.location


def test_registro_publico_crea_destinatario(client, app):
    response = post_con_csrf(
        client,
        "/register",
        data={
            "username": "nuevo_usuario",
            "password": "Usuario123A"
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    with app.app_context():
        db = get_db()
        usuario = db.execute(
            "SELECT role FROM users WHERE username = ?",
            ("nuevo_usuario",)
        ).fetchone()

        assert usuario is not None
        assert usuario["role"] == "recipient"


def test_login_correcto(client):
    response = iniciar_sesion(
        client,
        "empleado_test",
        "Empleado123A"
    )

    assert response.status_code == 200
    assert b"empleado_test" in response.data


def test_login_incorrecto(client):
    response = post_con_csrf(
        client,
        "/login",
        data={
            "username": "empleado_test",
            "password": "Incorrecta123A"
        },
        follow_redirects=True
    )

    assert response.status_code == 200
    assert "Usuario o contraseña incorrectos.".encode() in response.data


def test_destinatario_no_puede_crear_paquetes(client):
    iniciar_sesion(
        client,
        "destinatario_test",
        "Destinatario123A"
    )

    response = client.get(
        "/packages/create",
        follow_redirects=True
    )

    assert response.status_code == 200
    assert b"No tienes permiso para registrar paquetes." in response.data


def test_empleado_puede_crear_paquete(client, app):
    package_id, tracking_number = crear_paquete(client, app)

    assert package_id is not None
    assert tracking_number.startswith("TS-")

    with app.app_context():
        db = get_db()
        paquete = db.execute(
            "SELECT * FROM packages WHERE id = ?",
            (package_id,)
        ).fetchone()

        assert paquete is not None
        assert paquete["recipient_name_enc"] != "Juan García".encode("utf-8")


def test_empleado_puede_actualizar_seguimiento(client, app):
    package_id, tracking_number = crear_paquete(client, app)

    response = post_con_csrf(
        client,
        f"/packages/{package_id}/update",
        data={
            "status": "in_transit",
            "location": "Madrid",
            "description": "El paquete está en tránsito."
        },
        follow_redirects=True
    )

    assert response.status_code == 200

    with app.app_context():
        db = get_db()

        paquete = db.execute(
            "SELECT status FROM packages WHERE id = ?",
            (package_id,)
        ).fetchone()

        evento = db.execute(
            "SELECT * FROM tracking_events WHERE package_id = ?",
            (package_id,)
        ).fetchone()

        assert paquete["status"] == "in_transit"
        assert evento is not None
        assert evento["location_enc"] is not None
        assert evento["description_enc"] is not None
        assert evento["hmac_tag"] is not None
        assert evento["digital_signature"] is not None
        assert evento["signature_key_id"] is not None


def test_destinatario_no_puede_consultar_paquete_ajeno(client, app):
    package_id, tracking_number = crear_paquete(client, app)
    client.get("/logout", follow_redirects=True)
    iniciar_sesion(
        client,
        "otro_destinatario",
        "Destinatario456B"
    )

    response = client.get("/packages")

    assert response.status_code == 200
    assert tracking_number.encode() not in response.data


def test_destinatario_no_puede_ver_historial_ajeno(client, app):
    package_id, tracking_number = crear_paquete(client, app)
    client.get("/logout", follow_redirects=True)
    iniciar_sesion(
        client,
        "otro_destinatario",
        "Destinatario456B"
    )

    response = client.get(
        f"/packages/{package_id}/history",
        follow_redirects=True
    )

    assert response.status_code == 200
    assert b"No tienes permiso para consultar este paquete." in response.data


def test_rechaza_post_sin_csrf_token(client):
    """Verifica que la aplicación bloquee un POST sin token CSRF válido."""
    response = client.post(
        "/login",
        data={
            "username": "empleado_test",
            "password": "Empleado123A",
        },
        follow_redirects=True,
    )

    assert "Sesión caducada o petición no válida.".encode() in response.data