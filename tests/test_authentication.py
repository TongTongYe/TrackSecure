
import pytest
from flask import Flask

from database.db import get_db
from security.authentication import (
    registrar_usuario,
    autenticar_usuario
)


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["DATABASE"] = ":memory:"
    return app


@pytest.fixture
def contexto(app):
    # Creamos un único contexto para cada prueba.
    with app.app_context():

        # Utilizamos la misma función get_db() de TrackSecure.
        db = get_db()

        # Creamos la tabla en esa misma conexión.
        db.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
            )
        """)

        db.commit()

        yield

        # Cerramos la conexión al terminar la prueba.
        db.close()


def test_registrar_usuario_correctamente(contexto):
    correcto, mensaje = registrar_usuario(
        "usuario_test",
        "Password123"
    )

    assert correcto is True
    assert mensaje == "Usuario registrado correctamente."


def test_rechazar_usuario_duplicado(contexto):
    registrar_usuario("usuario_test", "Password123")

    correcto, mensaje = registrar_usuario(
        "usuario_test",
        "Password456"
    )

    assert correcto is False
    assert mensaje == "El nombre de usuario ya existe."


def test_autenticar_usuario_correctamente(contexto):
    registrar_usuario("usuario_test", "Password123")

    usuario = autenticar_usuario(
        "usuario_test",
        "Password123"
    )

    assert usuario is not None
    assert usuario["username"] == "usuario_test"


def test_rechazar_password_incorrecta(contexto):
    registrar_usuario("usuario_test", "Password123")

    usuario = autenticar_usuario(
        "usuario_test",
        "PasswordIncorrecta123"
    )

    assert usuario is None


def test_rechazar_usuario_inexistente(contexto):
    usuario = autenticar_usuario(
        "usuario_inexistente",
        "Password123"
    )

    assert usuario is None


def test_rechazar_password_debil(contexto):
    correcto, mensaje = registrar_usuario(
        "usuario_test",
        "password"
    )

    assert correcto is False
    assert "9 caracteres" in mensaje


def test_normalizar_nombre_usuario(contexto):
    registrar_usuario("Usuario_Test", "Password123")

    usuario = autenticar_usuario(
        "  USUARIO_TEST  ",
        "Password123"
    )

    assert usuario is not None
    assert usuario["username"] == "usuario_test"


def test_rechazar_rol_no_valido(contexto):
    correcto, mensaje = registrar_usuario(
        "usuario_test",
        "Password123",
        role="superadmin"
    )

    assert correcto is False
    assert mensaje == "Rol no válido."
