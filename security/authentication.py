
import hashlib #implementa algoritmos de cifrado y funciones hash seguras como SHA256, MD5
import secrets #generador de números aleatorios criptográficamente seguros- para generar salt
import hmac    #autenticación de mensajes basados en hash
from database.db import get_db
import unicodedata

# Configuración de PBKDF2-HMAC-SHA256
#estable n_iteraciones, el tamaño de salt y el tamaño de la clave son en byte
ITERATIONS = 600000
SALT_SIZE = 16 #16 byte
HASH_SIZE = 32 #32 byte

# Validación
#quita espacios y pasa a minuscula si está mayuscula
def normalizar_usuario(username):
    sin_tildes = "".join(
        c for c in unicodedata.normalize("NFKD", username)
        if not unicodedata.combining(c)
    )
    return sin_tildes.strip().casefold()

def validar_password(password):
    #requisitos de la contraseña
    if len(password) < 9:
        return "La contraseña debe tener al menos 9 caracteres."
    if not any(c.isupper() for c in password):
        return "La contraseña debe contener una mayúscula."

    if not any(c.islower() for c in password):
        return "La contraseña debe contener una minúscula."

    if not any(c.isdigit() for c in password):
        return "La contraseña debe contener un número."
    return None


# Obtener el hash de una contraseña utilizando PBKDF2
def generar_hash(password, salt, iterations=ITERATIONS):
    return hashlib.pbkdf2_hmac( #función para crear hash dada la contraseña
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations,
        dklen=HASH_SIZE
    )


# Registrar un nuevo usuario
def registrar_usuario(username, password, role="recipient"):
    username = normalizar_usuario(username)

    if not username:
        return False, "El nombre de usuario no puede estar vacío."
    error = validar_password(password)
    if error:
        return False, error
    if role not in ("admin", "employee", "recipient"):
        return False, "Rol no válido."

    # Generar una sal aleatoria y única
    salt = secrets.token_bytes(SALT_SIZE)

    # Derivar el hash de la contraseña
    password_hash = generar_hash(password, salt)

    # Guardamos salt y parámetros junto al hash.
    # Se utiliza el campo password_hash existente.
    hash_almacenado = (
        f"pbkdf2_sha256${ITERATIONS}$"
        f"{salt.hex()}${password_hash.hex()}"
    )

    db = get_db()

    #Almacenar los datos del usuario a la base de dato
    try:
        db.execute("""
            INSERT INTO users
            (username, password_hash, role)
            VALUES (?, ?, ?)
        """, (username, hash_almacenado, role))

        db.commit()
        return True, "Usuario registrado correctamente."

    except Exception as error:
        db.rollback()

        if "UNIQUE constraint failed" in str(error):
            return False, "El nombre de usuario ya existe."

        raise


# Autenticar un usuario
def autenticar_usuario(username, password):
    #buscar el usuario en la base de datos
    username = normalizar_usuario(username)
    db = get_db()

    #envia la consulta a base de datos para buscar salt, hash, iterations
    cursor = db.execute(""" 
        SELECT id, username, password_hash, role
        FROM users
        WHERE username = ?
    """, (username,))

    #recoge el resultado de la consulta
    usuario = cursor.fetchone()

    if usuario is None:
        print("Usuario o contraseña incorrectos.") #mensaje genérico para que el atacante no descubra
                                                    # qué nombres del ususario están registrados
        return None

    try: # Recuperar los datos almacenados
        algoritmo, iteraciones, salt_hex, hash_hex = (
            usuario["password_hash"].split("$")
        )

        if algoritmo != "pbkdf2_sha256":
            return None

        iteraciones = int(iteraciones)
        salt = bytes.fromhex(salt_hex)
        hash_guardado = bytes.fromhex(hash_hex)

        if (
            iteraciones < 600_000
            or len(salt) != SALT_SIZE
            or len(hash_guardado) != HASH_SIZE
        ):
            return None

        hash_calculado = generar_hash(
            password,
            salt,
            iteraciones
        )

    #con este hmac recorre siempre los 32bytes completos
    #Sin hmac, se corta la comparación en cuanto detecta el primer byte distinto
    #el ataquente podría deducir cuántos bytes iniciales acertó

        if hmac.compare_digest(hash_calculado, hash_guardado):
            return usuario

    except (ValueError, TypeError):
        return None

    return None