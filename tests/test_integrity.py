
import pytest

from security.integrity import generar_hmac, verificar_hmac


# PRUEBA 1: Generación y verificación correcta

def test_generar_y_verificar_hmac():

    mensaje = "El paquete está en tránsito."

    etiqueta = generar_hmac(mensaje)

    assert verificar_hmac(mensaje, etiqueta)


# PRUEBA 2: Detectar modificación del mensaje

def test_detectar_modificacion_mensaje():

    mensaje = "El paquete está en tránsito."

    etiqueta = generar_hmac(mensaje)

    mensaje_alterado = "El paquete ha sido entregado."

    assert not verificar_hmac(mensaje_alterado, etiqueta)


# PRUEBA 3: Detectar etiqueta incorrecta

def test_detectar_etiqueta_incorrecta():

    mensaje = "El paquete llegará mañana."

    etiqueta = generar_hmac(mensaje)

    etiqueta_alterada = bytearray(etiqueta)
    etiqueta_alterada[0] ^= 1

    assert not verificar_hmac(
        mensaje,
        bytes(etiqueta_alterada)
    )


# PRUEBA 4: Detectar etiqueta de longitud incorrecta

def test_etiqueta_longitud_incorrecta():

    mensaje = "Información del paquete."

    etiqueta_incorrecta = b"etiqueta"

    assert not verificar_hmac(
        mensaje,
        etiqueta_incorrecta
    )
