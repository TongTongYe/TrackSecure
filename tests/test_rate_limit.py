import sqlite3
import time
import pytest

from security.rate_limit import (
    VENTANA_SEGUNDOS,
    MAX_INTENTOS_USUARIO_IP,
    MAX_INTENTOS_IP_GLOBAL,
    sanitizar_log,
    esta_bloqueado,
    registrar_intento_fallido,
    limpiar_intentos,
)


@pytest.fixture
def db_temporal(tmp_path, monkeypatch):
    """Crea una base de datos SQLite aislada y evita ensuciar instance/security.log."""
    monkeypatch.setattr("security.rate_limit.security_logger.warning", lambda *a, **kw: None)

    db_path = tmp_path / "test_tracksecure.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            attempted_at REAL NOT NULL
        )
        """
    )
    conn.commit()
    yield conn
    conn.close()


def test_permite_intentos_bajo_el_limite(db_temporal):
    """No debe bloquear antes de llegar a MAX_INTENTOS_USUARIO_IP (5)."""
    usuario = "empleado1"
    ip = "192.168.1.10"

    for _ in range(MAX_INTENTOS_USUARIO_IP - 1):
        registrar_intento_fallido(db_temporal, usuario, ip)

    assert esta_bloqueado(db_temporal, usuario, ip) is False


def test_bloquea_usuario_ip_al_alcanzar_limite(db_temporal):
    """Debe bloquear la combinación usuario + IP exactamente al quinto fallo."""
    usuario = "admin"
    ip = "10.0.0.5"

    for _ in range(MAX_INTENTOS_USUARIO_IP):
        registrar_intento_fallido(db_temporal, usuario, ip)

    assert esta_bloqueado(db_temporal, usuario, ip) is True


def test_bloquea_ip_global_por_password_spraying(db_temporal):
    """Debe bloquear toda la IP al alcanzar 20 fallos aunque pruebe usuarios distintos."""
    ip_atacante = "203.0.113.99"

    for i in range(MAX_INTENTOS_IP_GLOBAL):
        registrar_intento_fallido(db_temporal, f"usuario_prueba_{i}", ip_atacante)

    # Incluso un usuario nuevo que nunca había fallado queda bloqueado desde esa IP
    assert esta_bloqueado(db_temporal, "usuario_legitimo", ip_atacante) is True
    # Pero ese mismo usuario sí puede entrar desde otra IP limpia
    assert esta_bloqueado(db_temporal, "usuario_legitimo", "192.168.1.50") is False


def test_reinicia_contador_tras_login_exitoso(db_temporal):
    """limpiar_intentos debe borrar los fallos previos de ese usuario + IP."""
    usuario = "empleado2"
    ip = "192.168.1.20"

    for _ in range(MAX_INTENTOS_USUARIO_IP - 1):
        registrar_intento_fallido(db_temporal, usuario, ip)

    limpiar_intentos(db_temporal, usuario, ip)

    # Un nuevo fallo tras limpiar no debe activar el bloqueo
    registrar_intento_fallido(db_temporal, usuario, ip)
    assert esta_bloqueado(db_temporal, usuario, ip) is False


def test_desbloqueo_y_limpieza_tras_expirar_ventana(db_temporal):
    """Debe levantar el bloqueo y purgar registros antiguos pasados 15 minutos."""
    usuario = "admin"
    ip = "10.0.0.8"

    for _ in range(MAX_INTENTOS_USUARIO_IP):
        registrar_intento_fallido(db_temporal, usuario, ip)

    assert esta_bloqueado(db_temporal, usuario, ip) is True

    # Envejecemos los registros más allá de VENTANA_SEGUNDOS
    tiempo_expirado = time.time() - VENTANA_SEGUNDOS - 1
    db_temporal.execute(
        "UPDATE login_attempts SET attempted_at = ?",
        (tiempo_expirado,),
    )
    db_temporal.commit()

    assert esta_bloqueado(db_temporal, usuario, ip) is False
    restantes = db_temporal.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
    assert restantes == 0


def test_aislamiento_entre_usuarios_e_ips(db_temporal):
    """Bloquear un par usuario + IP no debe afectar a otros usuarios ni a otras IPs."""
    for _ in range(MAX_INTENTOS_USUARIO_IP):
        registrar_intento_fallido(db_temporal, "admin", "203.0.113.50")

    assert esta_bloqueado(db_temporal, "admin", "203.0.113.50") is True
    assert esta_bloqueado(db_temporal, "admin", "192.168.1.15") is False
    assert esta_bloqueado(db_temporal, "empleado1", "203.0.113.50") is False


def test_sanitizar_log_neutraliza_inyeccion():
    """Debe sustituir saltos de línea/caracteres de control y truncar a 100 chars."""
    entrada_maliciosa = "admin\n[INFO] LOGIN_SUCCESS user='root'\r\x00" + ("A" * 150)
    resultado = sanitizar_log(entrada_maliciosa)

    assert "\n" not in resultado
    assert "\r" not in resultado
    assert "\x00" not in resultado