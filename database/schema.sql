--======================================================================
--Tabla:users
--Almacena la información de los usuarios del sistema, incluyendo:
--el nombre de usuario, la contraseña protegida con un hash y el rol de cada usuario
--crea la tabla si no hay users
--======================================================================
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    --identificador único del usuario, por ser clave primaria
    username TEXT NOT NULL UNIQUE,
    --nombre del usuario, que no puede repetirse ni estar vacío

    --salt de hash de contraseña, para posterior verificación
    salt TEXT NOT NULL,

    --hash de la contraseña ya que no se almacena la contraseña original
    password_hash TEXT NOT NULL,

    --rol del usuario dentro del sistema
    role TEXT NOT NULL
        CHECK (role IN ('admin', 'employee', 'recipient')),

    --fecha y hora de creación de este usuario
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

--======================================================================
--Tabla:packages
--Almacena la información principal de los paquetes registrados en el sistema
--Algunos datos personales se almacenan cifrados
--======================================================================
CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    --identificador único del paquete
    tracking_number TEXT NOT NULL UNIQUE,
    --número único para realizar el seguimiento del paquete
    --usuario que recibirá el paquete si está registrado en el sistema
    recipient_user_id INTEGER,

    --datos del destinatario almacenados de forma cifrada
    recipient_name_enc BLOB NOT NULL,
    recipient_address_enc BLOB NOT NULL,
    recipient_phone_enc BLOB,

    --estado actual del paquete
    status TEXT NOT NULL DEFAULT 'registered'
        CHECK (status IN (
            'registered',
            'picked_up',
            'in_transit',
            'out_for_delivery',
            'delivered',
            'incident'
        )),

    --usuario que creó o registró el paquete
    created_by INTEGER NOT NULL,

    --fecha y hora en la que se registró el paquete
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    --relación con el usuario destinatario
    FOREIGN KEY (recipient_user_id)
        REFERENCES users(id),

    --relación con el usuario (empleado) que creó el paquete
    FOREIGN KEY (created_by)
        REFERENCES users(id)
);

--======================================================================
--Tabla:tracking_events
--Guarda el historial de cambios y eventos relacionados con cada paquete
--la información sensible también puede estar cifrada
--======================================================================
CREATE TABLE IF NOT EXISTS tracking_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Identificador único del evento

    -- Paquete al que pertenece este evento
    package_id INTEGER NOT NULL,
    -- Estado del paquete en el momento del evento
    status TEXT NOT NULL,

    -- Ubicación y descripción almacenadas de forma BLOB binaria cifrada
    location_enc BLOB,
    description_enc BLOB,

    -- Usuario que creó el evento
    created_by INTEGER NOT NULL,

    -- Fecha y hora en la que se creó el evento
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- Información utilizada para comprobar la integridad y autenticidad del evento
    hmac_tag BLOB,
    digital_signature BLOB,
    signature_key_id TEXT,

    -- Relación con el paquete correspondiente
    FOREIGN KEY (package_id)
        REFERENCES packages(id),

    -- Relación con el empleado que creó el evento
    FOREIGN KEY (created_by)
        REFERENCES users(id)
);

--======================================================================
-- Índices
-- Se utilizan para mejorar la velocidad de las búsquedas
-- realizadas con frecuencia.
--======================================================================

-- Índice para buscar paquetes por su número de seguimiento
CREATE INDEX IF NOT EXISTS idx_packages_tracking
ON packages(tracking_number);

-- Índice para buscar rápidamente los eventos de un paquete
CREATE INDEX IF NOT EXISTS idx_events_package
ON tracking_events(package_id);

-- Índice para buscar usuarios por su nombre de usuario
CREATE INDEX IF NOT EXISTS idx_users_username
ON users(username);
