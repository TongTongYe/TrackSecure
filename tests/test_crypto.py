
import pytest

from security.crypto import cifrar_texto, descifrar_texto


# PRUEBA 1: Cifrar y descifrar correctamente

def test_cifrado_y_descifrado():

    mensaje = "El paquete llegará mañana a Madrid."

    cifrado = cifrar_texto(
        mensaje,
        "tracking:description:v1"
    )

    resultado = descifrar_texto(
        cifrado,
        "tracking:description:v1"
    )

    assert resultado == mensaje


# PRUEBA 2: Detectar modificaciones en los datos cifrados

def test_detectar_modificacion():

    mensaje = "El paquete está en tránsito."

    cifrado = cifrar_texto(
        mensaje,
        "tracking:description:v1"
    )

    alterado = bytearray(cifrado)

    # Modificamos un byte del mensaje cifrado
    alterado[-1] ^= 1

    with pytest.raises(ValueError):
        descifrar_texto(
            bytes(alterado),
            "tracking:description:v1"
        )


# PRUEBA 3: Rechazar un contexto incorrecto

def test_contexto_incorrecto():

    mensaje = "Dirección del destinatario."

    cifrado = cifrar_texto(
        mensaje,
        "package:address:v1"
    )

    with pytest.raises(ValueError):
        descifrar_texto(
            cifrado,
            "package:phone:v1"
        )
