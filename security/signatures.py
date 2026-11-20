
from pathlib import Path
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


# =====================================================
# CONFIGURACIÓN DE CLAVES RSA
# =====================================================

BASE_DIR = Path(__file__).resolve().parent.parent
KEY_DIR = BASE_DIR / "instance" / "keys"

PRIVATE_KEY_FILE = KEY_DIR / "rsa_private.pem"
PUBLIC_KEY_FILE = KEY_DIR / "rsa_public.pem"

KEY_DIR.mkdir(parents=True, exist_ok=True)

RSA_KEY_SIZE = 3072
RSA_PUBLIC_EXPONENT = 65537


# =====================================================
# CARGA Y GENERACIÓN DE CLAVES
# =====================================================

def cargar_claves():
    # Generar las claves solamente si todavía no existen ninguna
    if not PRIVATE_KEY_FILE.exists() and not PUBLIC_KEY_FILE.exists():
        clave_privada = rsa.generate_private_key(
            public_exponent=RSA_PUBLIC_EXPONENT,
            key_size=RSA_KEY_SIZE
        )

        clave_publica = clave_privada.public_key()

        private_pem = clave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_pem = clave_publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        PRIVATE_KEY_FILE.write_bytes(private_pem)
        PUBLIC_KEY_FILE.write_bytes(public_pem)

    # Si falta una de las dos claves, no generar otra pareja automáticamente
    if not PRIVATE_KEY_FILE.exists() or not PUBLIC_KEY_FILE.exists():
        raise ValueError(
            "Falta una de las claves RSA. Comprueba los archivos de claves."
        )

    clave_privada = serialization.load_pem_private_key(
        PRIVATE_KEY_FILE.read_bytes(),
        password=None
    )

    clave_publica = serialization.load_pem_public_key(
        PUBLIC_KEY_FILE.read_bytes()
    )

    # Comprobar que los archivos contienen claves RSA
    if not isinstance(clave_privada, rsa.RSAPrivateKey):
        raise ValueError("La clave privada no es una clave RSA válida.")

    if not isinstance(clave_publica, rsa.RSAPublicKey):
        raise ValueError("La clave pública no es una clave RSA válida.")

    # Comprobar tamaño y correspondencia de las claves
    if clave_privada.key_size != RSA_KEY_SIZE:
        raise ValueError("La clave privada RSA no tiene 3072 bits.")

    if clave_publica.key_size != RSA_KEY_SIZE:
        raise ValueError("La clave pública RSA no tiene 3072 bits.")

    if (
        clave_privada.public_key().public_numbers()
        != clave_publica.public_numbers()
    ):
        raise ValueError("Las claves RSA no pertenecen a la misma pareja.")

    return clave_privada, clave_publica


CLAVE_PRIVADA, CLAVE_PUBLICA = cargar_claves()


# Identificador de la clave pública
public_der = CLAVE_PUBLICA.public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

SIGNATURE_KEY_ID = hashlib.sha256(public_der).hexdigest()[:16]


# =====================================================
# GENERACIÓN DE FIRMA DIGITAL RSA-PSS
# =====================================================

def firmar_mensaje(mensaje):
    if isinstance(mensaje, str):
        mensaje = mensaje.encode("utf-8")

    if not isinstance(mensaje, bytes):
        raise TypeError("El mensaje debe ser texto o bytes.")

    firma = CLAVE_PRIVADA.sign(
        mensaje,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return firma


# =====================================================
# VERIFICACIÓN DE FIRMA DIGITAL RSA-PSS
# =====================================================

def verificar_firma(mensaje, firma, clave_publica=None):
    if isinstance(mensaje, str):
        mensaje = mensaje.encode("utf-8")

    if not isinstance(mensaje, bytes):
        return False

    if not isinstance(firma, bytes):
        return False

    if clave_publica is None:
        clave_publica = CLAVE_PUBLICA

    if not isinstance(clave_publica, rsa.RSAPublicKey):
        return False

    try:
        clave_publica.verify(
            firma,
            mensaje,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return True

    except (InvalidSignature, ValueError, TypeError):
        return False
