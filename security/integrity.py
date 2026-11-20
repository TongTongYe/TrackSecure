
import hashlib
import hmac
import secrets
from pathlib import Path


# =====================================================
# CONFIGURACIÓN DE LA CLAVE HMAC
# =====================================================

BASE_DIR = Path(__file__).resolve().parent.parent
KEY_DIR = BASE_DIR / "instance" / "keys"
KEY_FILE = KEY_DIR / "hmac.key"

KEY_DIR.mkdir(parents=True, exist_ok=True)

KEY_SIZE = 32  # 256 bits


# =====================================================
# CARGA Y GENERACIÓN DE LA CLAVE
# =====================================================

def cargar_clave_hmac():

    if not KEY_FILE.exists():

        clave_nueva = secrets.token_bytes(KEY_SIZE)

        try:
            with KEY_FILE.open("xb") as archivo:
                archivo.write(clave_nueva)

        except FileExistsError:
            pass

    clave = KEY_FILE.read_bytes()

    if len(clave) != KEY_SIZE:
        raise ValueError(
            "La clave HMAC debe tener exactamente 32 bytes."
        )

    return clave


CLAVE_HMAC = cargar_clave_hmac()


# =====================================================
# GENERACIÓN DE LA ETIQUETA HMAC
# =====================================================

def generar_hmac(mensaje):

    if isinstance(mensaje, str):
        mensaje = mensaje.encode("utf-8")

    if not isinstance(mensaje, bytes):
        raise TypeError("El mensaje debe ser texto o bytes.")

    etiqueta = hmac.new(
        CLAVE_HMAC,
        mensaje,
        hashlib.sha256
    ).digest()

    return etiqueta


# =====================================================
# VERIFICACIÓN DE LA ETIQUETA HMAC
# =====================================================

def verificar_hmac(mensaje, etiqueta):

    if isinstance(mensaje, str):
        mensaje = mensaje.encode("utf-8")

    if not isinstance(mensaje, bytes):
        return False

    if not isinstance(etiqueta, bytes):
        return False

    if len(etiqueta) != 32:
        return False

    etiqueta_calculada = generar_hmac(mensaje)

    return hmac.compare_digest(
        etiqueta_calculada,
        etiqueta
    )
