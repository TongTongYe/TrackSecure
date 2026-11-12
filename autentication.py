
import sqlite3 #crea y gestiona la base de datos de ususarios
import hashlib #implementa algoritmos de cifrado y funciones hash seguras como SHA256, MD5
import secrets #generador de números aleatorios criptográficamente seguros- para generar salt
import hmac    #autenticación de mensajes basados en hash
import getpass #al escribir contraseña oculta los carácteres

# Configuración de PBKDF2
#estable n_iteraciones, el tamaño de salt y el tamaño de la clave son en byte
ITERATIONS = 600000
SALT_SIZE = 16 #16 byte
KEY_SIZE = 32 #32 byte


# Crear la base de datos y la tabla de usuarios
def conectar_base_dato():
    conexion_bd = sqlite3.connect("usuarios.db") #conecta a una base de datos local llamado usuarios.db

    #setencia de SQL que crea una tabla llamada usuarios, esta tabla tiene 4 columnas:
        #username, salt almacenado en formato binario, pssword_hash, iteraciones para cifrar la contraseña
    conexion_bd.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            username TEXT PRIMARY KEY,
            salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            iterations INTEGER NOT NULL
        )
    """)

    return conexion_bd


# Obtener el hash de una contraseña utilizando PBKDF2
def generar_hash(password, salt, iterations):
    return hashlib.pbkdf2_hmac( #función para crear hash dada  la contraseña
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations,
        dklen=KEY_SIZE
    )


# Registrar un nuevo usuario
def registrar_usuario(username, password):
    #requisitos de la contraseña
    if len(password) < 9:
        print("La contraseña debe tener al menos 9 caracteres.")
        return
    if not any(c.isupper() for c in password):
        print("Error: La contraseña debe contener al menos una letra mayúscula.")
        return
    if not any(c.islower() for c in password):
        print("Error: La contraseña debe contener al menos una letra minúscula.")
        return

    if not any(c.isdigit() for c in password):
        print("Error: La contraseña debe contener al menos un número.")
        return

    # abre la conexión con la base de datos
    base_dato = conectar_base_dato()

    # Generar una sal aleatoria y única
    salt = secrets.token_bytes(SALT_SIZE)

    # Derivar el hash de la contraseña
    password_hash = generar_hash(password, salt, ITERATIONS)
    #Almacenar los datos del usuario a la base de dato
    try:
        base_dato.execute("""
            INSERT INTO usuarios
            (username, salt, password_hash, iterations)
            VALUES (?, ?, ?, ?)
        """, (username, salt, password_hash, ITERATIONS))

        base_dato.commit()
        print("Usuario registrado correctamente.")

    except sqlite3.IntegrityError:
        print("El nombre de usuario ya existe.")

    finally:
        base_dato.close()


# Autenticar un usuario
def autenticar_usuario(username, password):
    #buscar el usuario en la base de datos
    conn = conectar_base_dato()
    #envia la consulta a base de datos para buscar salt, hash, iterations
    cursor = conn.execute(""" 
        SELECT salt, password_hash, iterations
        FROM usuarios
        WHERE username = ?
    """, (username,))
    #recoge el resultado de la consulta
    usuario = cursor.fetchone()
    conn.close()

    if usuario is None:
        print("Usuario o contraseña incorrectos.") #mensaje genérico para que el atacante no descubra
                                                    # qué nombres del ususario están registrados
        return False

    # Recuperar los datos almacenados
    salt, hash_guardado, iterations = usuario

    # Calcular de nuevo el hash con la contraseña introducida
    hash_calculado = generar_hash(password, salt, iterations) #utiliza el salt que ha creado al registrarse para calcular el hash

    # Comparación en tiempo constante
    if hmac.compare_digest(hash_calculado, hash_guardado):
        print("Autenticación correcta. Bienvenido al sistema.")
        return True

    else:
        print("Usuario o contraseña incorrectos.")
        return False


# Menú principal

def main():
    while True:
        print("\n SISTEMA DE SEGUIMIENTO SEGURO DE PAQUETES")
        print("1. Registrar usuario")
        print("2. Iniciar sesión")
        print("3. Salir")

        try:
            opcion = int(input("Seleccione una opción: "))
        except ValueError:
            print("Entrada no válida. Introduzca un número (1, 2 o 3).")
            continue

        # Si la opción es 3, salimos del programa
        if opcion == 3:
            print("¡Saliendo del sistema. Hasta luego! 👋")
            break

        # Si la opción no es 1 ni 2, avisamos y volvemos al menú
        if opcion not in (1, 2):
            print("Opción no válida. Seleccione 1, 2 o 3.")
            continue

        # Aquí la opción es 1 o 2: pedimos los datos
        if opcion == 1:
            print("\n--- Registro de Usuario ---")
        else:
            print("\n--- Iniciar Sesión ---")

        user = input("Nombre de usuario: ")
        pasw = getpass.getpass("Contraseña: ")

        if opcion == 1:
            user =user.strip().casefold()
            registrar_usuario(user, pasw)
        else:
            user = user.strip().casefold()
            autenticar_usuario(user, pasw)


if __name__ == "__main__":
    main()
