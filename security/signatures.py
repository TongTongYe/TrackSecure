
from pathlib import Path                                                #Gestiona rutas y files
import hashlib                                                          #Calcula hash SHA-256

from cryptography.exceptions import InvalidSignature                    #Detecta firmas no válidas
from cryptography.hazmat.primitives import hashes, serialization        #Proporciona algoritmos hash como SHA-256
from cryptography.hazmat.primitives.asymmetric import padding, rsa      #Configura el padding de RSA-PSS y generar y gestionar claves de RSA

"""Para Integridad, autenticidad y no repudio"""


# CONFIGURACIÓN DE CLAVES RSA


BASE_DIR = Path(__file__).resolve().parent.parent               #se obtiene la ruta absoluta de la carpeta principal del proyecto: TrackSecure/
                                                                #dónde guardar las claves
KEY_DIR = BASE_DIR / "instance" / "keys"                        #KEY_DIR es la carpeta donde guardamos las claves: TrackSecure/instance/keys/

PRIVATE_KEY_FILE = KEY_DIR / "rsa_private.pem"                  #PRIVATE_KEY_FILE es el archivo concreto que contiene la clave privada: usada para firmar mensajes
PUBLIC_KEY_FILE = KEY_DIR / "rsa_public.pem"                    #PUBLIC_KEY_FILE es el archivo concreto que contiene la clave pública: usada para verificar firmas

KEY_DIR.mkdir(parents=True, exist_ok=True)                      #python crea el file para guardar claves si no existe, también sus carp superiores instance/keys

RSA_KEY_SIZE = 3072                                             #claves de RSA son de 3072 bits                   
RSA_PUBLIC_EXPONENT = 65537                                     #exponente público (e) con su valor habitual: 65537 (2^16 +1)



# CARGA Y GENERACIÓN DE CLAVES

def cargar_claves():

    # Generar las claves solamente si todavía no existen ninguna
    if not PRIVATE_KEY_FILE.exists() and not PUBLIC_KEY_FILE.exists():          # Generar una pareja de claves RSA si todavía no existe ninguna de las 2.
                                                                                # Si falta solamente una, no queremos crear otra automáticamente, ya que podría producirse 
                                                                                #una incompatibilidad entre las claves.

        clave_privada = rsa.generate_private_key(                               # Se genera una nueva clave privada de RSA con public_exponent=65537 y key_size=3072
            public_exponent=RSA_PUBLIC_EXPONENT,                                # Kpv necesita (d, n) => d se genera por e y n
            key_size=RSA_KEY_SIZE
        )

        clave_publica = clave_privada.public_key()                              # A partir de la clave privada obtenemos su clave pública correspondiente
                                                                                # Kpub = (e, n)

        private_pem = clave_privada.private_bytes(                              # Convierte la clave privada en bytes para poder guardarla en un archivo: binario a texto ASCII
            encoding=serialization.Encoding.PEM,                                # utiliza el formato PEM, que representa la clave en un formato de texto codificado

            format=serialization.PrivateFormat.PKCS8,                           # forma de ordenar datos en archivo, utiliza el formato PKCS8 para almacenar claves privadas: todos los webs 
                                                                                #u otro lenguaje de programación pueda leer

            encryption_algorithm=serialization.NoEncryption()                   # no cifra el archivo de la clave privada, leerla sin pedir contraseña humana
        )

        public_pem = clave_publica.public_bytes(
            
            encoding=serialization.Encoding.PEM,                                # Convierte la clave publica en bytes para poder guardarla en un archivo: binario a texto ASCII
            format=serialization.PublicFormat.SubjectPublicKeyInfo              # SubjectPublicKeyInfo es un formato estándar para almacenar claves públicas
        )

        # Guarda cada clave en su archivo correspondiente
        PRIVATE_KEY_FILE.write_bytes(private_pem)
        PUBLIC_KEY_FILE.write_bytes(public_pem)

    # Comprueba que existen las dos claves
    # Si falta una de las dos claves, no generar otra pareja automáticamente
    if not PRIVATE_KEY_FILE.exists() or not PUBLIC_KEY_FILE.exists():
        raise ValueError(
            "Falta una de las claves RSA. Comprueba los archivos de claves."
        )

    clave_privada = serialization.load_pem_private_key(                             # Lee el archivo de la clave privada y lo convierte de nuevo en un objeto RSA que Python puede utilizar
        PRIVATE_KEY_FILE.read_bytes(),
        password=None                                                               # antes hemos utilizado NoEncryption() => la clave privada no necesita contraseña para cargarse
    )

    clave_publica = serialization.load_pem_public_key(                              # Lee el archivo de la clave publica y lo convierte de nuevo en un objeto RSA que Python puede utilizar
        PUBLIC_KEY_FILE.read_bytes()
    )


    # Comprobar que los archivos contienen claves RSA
        #Comprueba que el objeto cargado es realmente una clave privada RSA
    if not isinstance(clave_privada, rsa.RSAPrivateKey):
        raise ValueError("La clave privada no es una clave RSA válida.")

        #Comprueba lo mismo para la clave pública.
    if not isinstance(clave_publica, rsa.RSAPublicKey):
        raise ValueError("La clave pública no es una clave RSA válida.")

    # Comprobar tamaño de las claves
    if clave_privada.key_size != RSA_KEY_SIZE:
        raise ValueError("La clave privada RSA no tiene 3072 bits.")

    if clave_publica.key_size != RSA_KEY_SIZE:
        raise ValueError("La clave pública RSA no tiene 3072 bits.")

    # Comprobar que pertenecen a la misma pareja
    if (
        clave_privada.public_key().public_numbers() != clave_publica.public_numbers()
    ):
        raise ValueError("Las claves RSA no pertenecen a la misma pareja.")

    return clave_privada, clave_publica

# Guardamos las claves en dos variables globales para utilizarlas después
CLAVE_PRIVADA, CLAVE_PUBLICA = cargar_claves()


# Identificador de la clave pública
public_der = CLAVE_PUBLICA.public_bytes(
    encoding=serialization.Encoding.DER,                        #Convierte la clave pública a formato DER (convierte en binario)
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

SIGNATURE_KEY_ID = hashlib.sha256(public_der).hexdigest()[:16]  #hashlib.sha256(public_der) calcula el hash SHA-256 de la clave pública.
                                                                #.hexdigest() convierte el resultado en una cadena hexadecimal.
                                                                #[:16] conserva solamente los primeros 16 caracteres.



# GENERACIÓN DE FIRMA DIGITAL RSA-PSS

def firmar_mensaje(mensaje):
    if isinstance(mensaje, str):                                #Si recibimos texto, lo convertimos en bytes
        mensaje = mensaje.encode("utf-8")

    if not isinstance(mensaje, bytes):
        raise TypeError("El mensaje debe ser texto o bytes.")

    firma = CLAVE_PRIVADA.sign(                     #Utilizamos la clave privada para generar una firma digital
        mensaje,
        padding.PSS(                                #Indica que utilizamos RSA-PSS: Es un esquema de padding diseñado para firmas digitales RSA.
            mgf=padding.MGF1(hashes.SHA256()),      #Usamos MGF1: función usada por RSA-PSS para generar una máscara usando SHA-256
            salt_length=padding.PSS.MAX_LENGTH      #Longitud de salt es la longitud máxima permitida por padding y el tamaño de la clave. salt aporta aleoatoriedad a la firma
        ),
        hashes.SHA256()                             #Usamos SHA-256 para calcular hash del mensaje durante la firma
    )

    return firma



# VERIFICACIÓN DE FIRMA DIGITAL RSA-PSS
     #Comprueba si una firma digital es válida o no
def verificar_firma(mensaje, firma, clave_publica=None):                #recibe 3 parámetros: mensaje original a verificar, firma digital recibida, clave pública para comprobar la 
                                                                        # firma
                                                                        #clave_publica=None => parámetro pasa a ser opcional, porque se usa la clave pública predeterminada 
                                                                        # o proporcionar otra clave pública

    if isinstance(mensaje, str):                                        #pasa el mensaje de texto a bytes                              
        mensaje = mensaje.encode("utf-8")

    if not isinstance(mensaje, bytes):                                  #si mensaje no es bytes => retorna False, verificación incorrecta
        return False

    if not isinstance(firma, bytes):                                    #si la firma no es bytes => retorna False
        return False

    if clave_publica is None:                                           #Si clave pública es opcional y no proporcionamos una clave pública => utilizamos la clave pública de TrackSecure
        clave_publica = CLAVE_PUBLICA

    if not isinstance(clave_publica, rsa.RSAPublicKey):                 #Es realmente una clave pública RSA?
        return False

    try:
        clave_publica.verify(                                           #Verificación es con clave pública
            firma,                                                      # Verifica la firma se obtiene un hash de mensaje, 
            mensaje,        
            padding.PSS(                                                #Usa MGF1 que tiene como entra una semilla o seed de longitud variado y genera una salida de longitud exacta
                                                                        # que necesite el algoritmo usando SHA-256
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH                      # long = longitud máxima de padding PSS
            ),
            hashes.SHA256()
        )

        return True

    except (InvalidSignature, ValueError, TypeError):
        return False
