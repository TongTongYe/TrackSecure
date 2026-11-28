# Usamos AES-256-GCM, que es un cifrado simétrico para cifrar y la información original se recupera usando la misma clave secreta.
import secrets              #permite generar valores aleatorios seguros desde el punto de vista criptográfico
from pathlib import Path

from cryptography.exceptions import InvalidTag  #importamos excepción que puede aparecer cuando la autenticación de AES-GCM falla
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  #implementación de AES-GCM que proporciona la biblioteca cryptography

# En esta parte tiene 3 principales cosas: 
#   - generar y guardar una clave secreta AES
#   - trasnformar un texto original en datos cifrados
#   - descifrar el cifrado para recuperar el texto original y comprobar que no ha sido manipulado


# CONFIGURACIÓN Y GESTIÓN DE CLAVES

    #Definimos las rutas
BASE_DIR = Path(__file__).resolve().parent.parent   #se obtiene la ruta absoluta de la carpeta principal del proyecto: TrackSecure/
                                                    #dónde guardar las claves
KEY_DIR = BASE_DIR / "instance" / "claves_privadas"    #KEY_DIR es la carpeta donde guardamos las claves: TrackSecure/instance/keys/
KEY_FILE = KEY_DIR / "aes_gcm.key"          #KEY_FILE es el archivo concreto que contiene la clave

KEY_DIR.mkdir(parents=True, exist_ok=True)      #python crea la carpeta para guardar claves si no existe, también sus carp superiores

    # Comprobamos si existe una clave AES, si no, se genera una nueva
def cargar_clave():
    
    if not KEY_FILE.exists():                   # Comprobamos si exite la clave: si no existe el archivo = no existe la clave

        clave_nueva = AESGCM.generate_key(bit_length=256)   # si no, generamos una clave AES de 256 bits
        try:
            with KEY_FILE.open("xb") as archivo:            # abre el archivo en modo exclusivo para escritura cuando el file no existe que no borra ni reemplaza, si el archivo 
                                                            #ya existe => ERROR, (x:solo un archivo clave) y binario (b)
                archivo.write(clave_nueva)                  # guardamos la clave en el archivo KEY_FILE

        except FileExistsError:                 #Si el archivo ya existe => pass
            pass

    clave = KEY_FILE.read_bytes()               #se lee la clave guardada en bytes
    if len(clave) != 32:                        #comprobamos el tamaño de la clave, que tiene que ser de 32 bytes
        raise ValueError("La clave AES debe tener exactamente 32 bytes.")

    return clave


    #Creamos el objeto de cifrado
CLAVE_AES = cargar_clave()              #creamos una clave y la guardamos en CLAVE_AES
cifrador = AESGCM(CLAVE_AES)            #creammos un objeto de cifrado AES-GCM usando la clave anterior



# CIFRADO AES-256-GCM

#ejemplo: contexto: inf adicional, texto:susana
def cifrar_texto(texto, contexto):

    if not isinstance(texto, str):              #comprobamos el tipo de dato, que el texto tiene que ser una cadena de chars
        raise TypeError("El texto debe ser una cadena.")

    if not isinstance(contexto, str) or not contexto:   #comprobamos el contexto es una cadena y no esté vacío
        raise ValueError("Debe indicarse un contexto válido.")

    # generamos Nonce aleatorio de 12 bytes (96 bits) con secrets
    # utilizar un nonce diferente en cada operación permite cifrar el mismo mensaje varias veces sin producir el mismo resultado
    nonce = secrets.token_bytes(12)             #nonce (Number used once)

    # Datos autenticados adicionales (AAD) que son aquella información que no se cifra pero sí se protege por AES-GCM para guardar integridad y autenticidad
    aad = contexto.encode("utf-8")              #aad = contexto pasado a bytes

    # Ciframos el texto y genera etiqueta de autenticación
    texto_cifrado = cifrador.encrypt(
        nonce,                              # recibe: valor aleatorio nonce de 12 bytes
        texto.encode("utf-8"),                      # texto original en bytes
        aad                                         # aad
    ) #la etiqueta de autentificación 16bytes

    # Guardamos nonce + texto cifrado + etiqueta
    return nonce + texto_cifrado



# DESCIFRADO AES-256-GCM

def descifrar_texto(datos_cifrados, contexto):          #operación inversa al cifrado

    if not isinstance(contexto, str) or not contexto:
        raise ValueError("Debe indicarse un contexto válido.")

    if len(datos_cifrados) < 12 + 16:
        raise ValueError("Los datos cifrados están incompletos.")

    nonce = datos_cifrados[:12]
    texto_cifrado = datos_cifrados[12:]

    aad = contexto.encode("utf-8")

    try:

        texto_original = cifrador.decrypt(          #el mismo objeto AES-GCM con misma clave hace operación de descifrado recibiendo:
            nonce,                                      #nonce
            texto_cifrado,                              #texto cifrado junto con su etiqueta 
            aad                                         #el aad original
        )                                           #AES-GCM comprueba la etiqueta de autenticación con aad y si es correcta descifra

        return texto_original.decode("utf-8")       #pasa de bytes en texto con decode

    #controlamos los errores de autenticación
    except (InvalidTag, UnicodeDecodeError):
        raise ValueError(
            "Error de autenticación: los datos han sido modificados "
            "o la clave/contexto no es correcto."
        ) from None
