import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import time

VENTANA_SEGUNDOS = 15 * 60       # 15 minutos
MAX_INTENTOS_USUARIO_IP = 5      # Máx. 5 fallos por usuario + IP
MAX_INTENTOS_IP_GLOBAL = 20      # Máx. 20 fallos globales por IP

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "instance" / "security.log"


#permite registrar información sobre lo que sucede en la aplicación: intentos fallidos, actividades sospechosas
def configurar_logger_seguridad():
    logger = logging.getLogger("tracksecure.security") #nombre interno de logger, para identificación en Python
    #si ya existe lo devuelve
    if logger.handlers:
        return logger
     #permite registrar mensajes inf, warning, error.
    logger.setLevel(logging.INFO)
    #asegura exista la carpeta
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    #si no existe lo crea
    if not LOG_FILE.exists():
        fd = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
    #creación de manejador .log
    handler = RotatingFileHandler(
        LOG_FILE, maxBytes=2_000_000, backupCount=5, encoding="utf-8"
    )
    #formato de los mensajes
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z"
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger

#iniciar logger, escribe inf mediante security_loger.inf/.warining()
security_logger = configurar_logger_seguridad()

#limpio los datos antes de introducirlos en los registros de seguridad
def sanitizar_log(valor):
    return "".join(c if c.isprintable() else "?" for c in str(valor))[:100]

#comprobar que el usuario o una ip están bloqueados
def esta_bloqueado(db, username, ip_address):
    #el tiempo instante correspondiente a hace 15 min
    limite_tiempo = time.time() - VENTANA_SEGUNDOS

    #elimina la tabla login_attempts los intentos fallidos que tienen más de 15min
    db.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (limite_tiempo,))
    db.commit()
    #contar los intentos de un usuario desde una ip
    fallos_usuario_ip = db.execute("""
        SELECT COUNT(*) FROM login_attempts
        WHERE username = ? AND ip_address = ? AND attempted_at >= ?
    """, (username, ip_address, limite_tiempo)).fetchone()[0]

    if fallos_usuario_ip >= MAX_INTENTOS_USUARIO_IP:
        return True
    #comprobar los inentos globales de una IP, ya no se filtra por user_name
    fallos_ip = db.execute("""
        SELECT COUNT(*) FROM login_attempts
        WHERE ip_address = ? AND attempted_at >= ?
    """, (ip_address, limite_tiempo)).fetchone()[0]

    return fallos_ip >= MAX_INTENTOS_IP_GLOBAL

#guarda un intento fallido en security.log
def registrar_intento_fallido(db, username, ip_address):
    db.execute("""
        INSERT INTO login_attempts (username, ip_address, attempted_at)
        VALUES (?, ?, ?)
    """, (username, ip_address, time.time()))
    db.commit()

    security_logger.warning(
        "LOGIN_FAILED user='%s' ip='%s'",
        sanitizar_log(username),
        sanitizar_log(ip_address),
    )

#limpiar los intentos después de iniciar sesión correcto
def limpiar_intentos(db, username, ip_address):
    db.execute("""
        DELETE FROM login_attempts
        WHERE username = ? AND ip_address = ?
    """, (username, ip_address))
    db.commit()