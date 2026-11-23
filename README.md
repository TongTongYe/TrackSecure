# TrackSecure: Sistema de seguimiento seguro de paquetes

## 1. Descripción del proyecto

TrackSecure es una aplicación web desarrollada en Python con Flask y SQLite que permite gestionar y realizar el seguimiento de paquetes durante todo el proceso de envío.

El objetivo principal del proyecto es aplicar técnicas criptográficas para garantizar la **confidencialidad, integridad y autenticidad** de la información.

La aplicación utiliza diferentes mecanismos criptográficos para proteger los datos personales de los destinatarios y verificar que los registros del historial de seguimiento no hayan sido modificados.

## 2. Funcionalidades principales

La aplicación dispone de tres roles de usuario:

- **Administrador:** gestiona el sistema y puede consultar los paquetes.
- **Empleado de logística:** registra paquetes y actualiza su estado durante el envío.
- **Destinatario:** consulta sus propios paquetes y su historial de seguimiento.

Entre las funcionalidades principales se encuentran:

- Registro e inicio de sesión de usuarios.
- Autenticación mediante contraseñas almacenadas como hashes.
- Registro y consulta de paquetes.
- Generación de números de seguimiento únicos.
- Actualización del estado de los paquetes.
- Consulta del historial de seguimiento.
- Cifrado de información personal.
- Verificación de la integridad y autenticidad de los eventos.

## 3. Tecnologías utilizadas

- **Python:** lenguaje de programación.
- **Flask:** framework para desarrollar la aplicación web.
- **SQLite:** sistema de gestión de bases de datos.
- **Cryptography:** biblioteca para operaciones criptográficas.
- **Pytest:** framework para realizar pruebas automatizadas.

## 4. Algoritmos criptográficos

TrackSecure utiliza los siguientes algoritmos:

| Función | Algoritmo | Finalidad |
|---|---|---|
| Cifrado simétrico | AES-256-GCM | Proteger los datos personales y la información de seguimiento. |
| Integridad | HMAC-SHA256 | Detectar modificaciones en los registros. |
| Firma digital | RSA-3072 con RSA-PSS y SHA-256 | Verificar la autenticidad de los registros. |
| Hash de contraseñas | PBKDF2-HMAC-SHA256 | Almacenar contraseñas de forma segura. |

### 4.1. Cifrado AES-256-GCM

Los datos personales de los destinatarios, como el nombre, la dirección y el teléfono, se almacenan cifrados.

También se cifran la ubicación y la descripción de los eventos de seguimiento.

AES-GCM proporciona confidencialidad y autenticación del texto cifrado mediante una etiqueta de autenticación.

### 4.2. HMAC-SHA256

Se utiliza HMAC con SHA-256 para comprobar la integridad de los registros de seguimiento.

Cuando se crea un evento, se genera un código HMAC que posteriormente se verifica al consultar el historial.

### 4.3. Firma digital RSA

Cada evento de seguimiento se firma digitalmente mediante RSA-3072 y el esquema RSA-PSS con SHA-256.

La aplicación verifica la firma utilizando la clave pública correspondiente, permitiendo detectar modificaciones en los datos firmados.

### 4.4. Protección de contraseñas

Las contraseñas no se almacenan directamente en la base de datos.

Se utiliza PBKDF2-HMAC-SHA256 con 600.000 iteraciones y un salt aleatorio de 16 bytes para generar los hashes.

## 5. Gestión de claves criptográficas

Las claves criptográficas se almacenan en el directorio privado `instance/keys/`.

Este directorio contiene:

- `aes_gcm.key`: clave de cifrado AES-256-GCM.
- `hmac.key`: clave secreta para HMAC-SHA256.
- `rsa_private.pem`: clave privada RSA.
- `rsa_public.pem`: clave pública RSA.

Estas claves se generan automáticamente cuando no existen.

**Importante:** las claves privadas y los archivos de configuración sensibles no deben compartirse ni subirse a repositorios públicos.

Si se conserva una base de datos con información cifrada, deben conservarse también las claves correspondientes. No se deben sustituir por otras nuevas, ya que los datos cifrados existentes dejarían de poder descifrarse y las firmas anteriores no podrían verificarse.

## 6. Instalación y configuración

### 6.1. Requisitos previos

- Python instalado.
- Windows PowerShell o una terminal compatible.

### 6.2. Crear un entorno virtual

Desde el directorio raíz del proyecto:

```powershell
python -m venv venv
```

Activar el entorno virtual:

```powershell
.\venv\Scripts\Activate.ps1
```

### 6.3. Instalar dependencias

```powershell
python -m pip install -r requirements.txt
```

### 6.4. Configurar la clave secreta de Flask

Antes de ejecutar la aplicación, configurar la variable de entorno:

```powershell
$env:TRACKSECURE_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

Esta variable se utiliza para proteger las sesiones de usuario.

Para un despliegue persistente, debe configurarse una clave secreta estable y conservarla de forma segura.

## 7. Ejecución de la aplicación

Con el entorno virtual activado y la variable de entorno configurada, ejecutar:

```powershell
python app.py
```

Abrir el navegador y acceder a:

http://127.0.0.1:5000

## 8. Ejecución de las pruebas

Para ejecutar todas las pruebas automatizadas:

```powershell
python -m pytest -v
```

Las pruebas verifican el funcionamiento de:

- Cifrado y descifrado AES-256-GCM.
- Generación y verificación de HMAC-SHA256.
- Generación y verificación de firmas RSA.
- Registro y autenticación de usuarios.
- Rutas y funcionalidades principales de la aplicación.

## 9. Estructura del proyecto

```text
TrackSecure/
│
├── app.py
├── authentication.py
├── requirements.txt
│
├── database/
│   ├── db.py
│   └── schema.sql
│
├── security/
│   ├── crypto.py
│   ├── integrity.py
│   └── signatures.py
│
├── tests/
│   ├── test_app.py
│   ├── test_authentication.py
│   ├── test_crypto.py
│   ├── test_integrity.py
│   └── test_signatures.py
│
├── templates/
├── static/
│   └── css/
│
├── instance/
│   ├── tracksecure.db
│   └── keys/
│
└── README.md
```

## 10. Conclusión

TrackSecure demuestra la aplicación práctica de diferentes mecanismos criptográficos en un sistema de seguimiento de paquetes.

La combinación de cifrado autenticado, códigos HMAC, firmas digitales y protección de contraseñas permite proteger la información y detectar posibles modificaciones no autorizadas durante el proceso de envío.