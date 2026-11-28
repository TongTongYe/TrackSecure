
import hashlib                  #Proporciona algoritmos de hash como SHA-256
import hmac                     #Crea y verifica HMAC (combina hash y clave secreta)
import secrets                  #Genera bytes aleotorios de forma segura
from pathlib import Path        #Gestiona rutas



# CONFIGURACIÓN DE LA CLAVE HMAC

    #Definimos las rutas
BASE_DIR = Path(__file__).resolve().parent.parent   #se obtiene la ruta absoluta de la carpeta principal del proyecto: TrackSecure/
                                                    #dónde guardar las claves
KEY_DIR = BASE_DIR / "instance" / "claves_privadas"            #KEY_DIR es la carpeta donde guardamos las claves: TrackSecure/instance/keys/
KEY_FILE = KEY_DIR / "hmac.key"                     #KEY_FILE es el archivo concreto que contiene la clave

KEY_DIR.mkdir(parents=True, exist_ok=True)          #python crea el file para guardar claves si no existe, también sus carp superiores instance/keys


KEY_SIZE = 32  # 256 bits



# CARGA Y GENERACIÓN DE LA CLAVE

    # Comprobamos si existe una clave HMAC, si no, se genera una nueva
def cargar_clave_hmac():

    if not KEY_FILE.exists():                               # Comprobamos si exite la clave: si no existe el archivo = no existe la clave

        clave_nueva = secrets.token_bytes(KEY_SIZE)         # si no, generamos una clave HMAC de 32bytes (256 bits)

        try:
            with KEY_FILE.open("xb") as archivo:            # abre el archivo en modo exclusivo para escritura cuando el file no existe, no borra ni reemplaza, si el archivo 
                                                            #ya existe => ERROR, (x:solo un archivo clave) y binario (b)
                archivo.write(clave_nueva)                  # guardamos la clave en el archivo KEY_FILE

        except FileExistsError:                             # Si el archivo ya existe => pass
            pass

    clave = KEY_FILE.read_bytes()

    if len(clave) != KEY_SIZE:                              #comprobamos el tamaño de la clave, que tiene que ser de 32 bytes
        raise ValueError(
            "La clave HMAC debe tener exactamente 32 bytes."
        )

    return clave

    # Creamos una clave de HMAC
CLAVE_HMAC = cargar_clave_hmac()



# GENERACIÓN DE LA ETIQUETA HMAC
    #Nos llega un mensaje => pasarlo a hmac
def generar_hmac(mensaje):
    # Si el mensaje es un string => pasa a ser bytes
    if isinstance(mensaje, str):
        mensaje = mensaje.encode("utf-8")

    # Si tras la conversión, no se ha transformado en bytes => ERROR
    if not isinstance(mensaje, bytes):
        raise TypeError("El mensaje debe ser texto o bytes.")

    # Con hmac.new => generar una hmac. hmac.new() recibe 3 parámetros:
    etiqueta = hmac.new(                                    
        CLAVE_HMAC,                                         #la clave de hmac,
        mensaje,                                            #mensaje
        hashlib.sha256                                      #algoritmo hash usado
    ).digest()                                              # cambia HMAC = HMAC-SHA256(CLAVE, mensaje) el resultado(SHA-256 sale en bits) a bytes

    return etiqueta



# VERIFICACIÓN DE LA ETIQUETA HMAC
    #Nos llega un mensaje y un hmac => comprobamos si hmac de este mensaje = hmac
def verificar_hmac(mensaje, etiqueta):
    # Comprueba si etiqueta es bytes o no:
    if not isinstance(etiqueta, bytes):
        return False

    # Comprueba si la longitud de etiqueta tiene 32 bytes o no:
    if len(etiqueta) != 32:
        return False                                    # Si no retorna False

    # Genera con el mensaje dado, su correspondiente hmac
    try:
        etiqueta_calculada = generar_hmac(mensaje)
    # Si se produce algún ERROR de tipo o ERROR de valor => retorna False
    except (TypeError, ValueError):
        return False

    # Comprobamos si se coinciden
    return hmac.compare_digest(
        etiqueta_calculada,
        etiqueta
    )
