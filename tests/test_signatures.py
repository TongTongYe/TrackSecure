
from security.signatures import (
    firmar_mensaje,
    verificar_firma,
    CLAVE_PUBLICA
)

from cryptography.hazmat.primitives.asymmetric import rsa

# RSA puede firmar y verificar un mensaje correctamente?
def test_firmar_y_verificar():
    mensaje = "El paquete está en tránsito."

    firma = firmar_mensaje(mensaje)

    assert verificar_firma(mensaje, firma)


# Si modificamos el mensaje, la firma deja de ser válida?
def test_detectar_modificacion_mensaje():
    mensaje = "El paquete está en tránsito."

    firma = firmar_mensaje(mensaje)

    mensaje_modificado = "El paquete ha sido entregado."

    assert not verificar_firma(mensaje_modificado, firma)


# Si modificamos la firma, la verificación falla?
def test_detectar_modificacion_firma():
    mensaje = "El paquete llegará mañana."

    firma = firmar_mensaje(mensaje)

    firma_alterada = bytearray(firma)
    firma_alterada[-1] ^= 1

    assert not verificar_firma(mensaje, bytes(firma_alterada))


# Una clave pública diferente no puede verificar la firma original?
def test_clave_publica_incorrecta():
    mensaje = "Información del seguimiento."

    firma = firmar_mensaje(mensaje)

    otra_clave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    otra_clave_publica = otra_clave_privada.public_key()

    assert not verificar_firma(
        mensaje,
        firma,
        otra_clave_publica
    )
