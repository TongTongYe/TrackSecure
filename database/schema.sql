-- ======================================================================
-- Tabla: users
-- Almacena la información de los usuarios del sistema, incluyendo
-- el nombre normalizado, el hash PBKDF2 de la contraseña y su rol.
-- ======================================================================
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL
        CHECK (role IN ('admin', 'employee', 'recipient')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ======================================================================
-- Tabla: packages
-- Almacena los paquetes registrados. Los datos personales del
-- destinatario se guardan cifrados con AES-256-GCM (BLOB).
-- ======================================================================
CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tracking_number TEXT NOT NULL UNIQUE,
    recipient_user_id INTEGER,

    -- Datos personales cifrados (nonce + ciphertext + tag)
    recipient_name_enc BLOB NOT NULL,
    recipient_address_enc BLOB NOT NULL,
    recipient_phone_enc BLOB,

    status TEXT NOT NULL DEFAULT 'registered'
        CHECK (status IN (
            'registered',
            'picked_up',
            'in_transit',
            'out_for_delivery',
            'delivered',
            'incident'
        )),

    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- Etiqueta HMAC-SHA256 de integridad de toda la fila
    row_hmac BLOB NOT NULL
        CHECK (length(row_hmac) = 32),

    FOREIGN KEY (recipient_user_id)
        REFERENCES users(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (created_by)
        REFERENCES users(id)
        ON DELETE RESTRICT
);
-- ======================================================================
-- Tabla: tracking_events
-- Historial inmutable de eventos de seguimiento. Cada registro exige
-- etiqueta HMAC-SHA256 y firma digital RSA-PSS obligatorias.
-- ======================================================================
CREATE TABLE IF NOT EXISTS tracking_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id INTEGER NOT NULL,

    status TEXT NOT NULL
        CHECK (status IN (
            'registered',
            'picked_up',
            'in_transit',
            'out_for_delivery',
            'delivered',
            'incident'
        )),

    -- Ubicación y descripción cifradas con AES-256-GCM
    location_enc BLOB,
    description_enc BLOB,

    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- Integridad, autenticidad y no repudio obligatorios
    hmac_tag BLOB NOT NULL
        CHECK (length(hmac_tag) = 32),
    digital_signature BLOB NOT NULL,
    signature_key_id TEXT NOT NULL
        CHECK (length(signature_key_id) = 16),

    FOREIGN KEY (package_id)
        REFERENCES packages(id)
        ON DELETE RESTRICT,

    FOREIGN KEY (created_by)
        REFERENCES users(id)
        ON DELETE RESTRICT
);

-- ======================================================================
-- Triggers de inmutabilidad para tracking_events
-- Impiden modificar o borrar eventos una vez firmados.
-- ======================================================================
CREATE TRIGGER IF NOT EXISTS prevent_tracking_events_update
BEFORE UPDATE ON tracking_events
BEGIN
    SELECT RAISE(ABORT, 'Los eventos de seguimiento son inmutables.');
END;

CREATE TRIGGER IF NOT EXISTS prevent_tracking_events_delete
BEFORE DELETE ON tracking_events
BEGIN
    SELECT RAISE(ABORT, 'No se permite eliminar eventos de seguimiento.');
END;

-- ======================================================================
-- Tabla: login_attempts
-- Registra intentos fallidos de inicio de sesión para frenar ataques
-- de fuerza bruta y password spraying.
-- ======================================================================
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    attempted_at REAL NOT NULL
);

-- ======================================================================
-- Índices
-- (Las columnas UNIQUE como username y tracking_number ya crean su
-- propio índice automáticamente en SQLite).
-- ======================================================================

-- Buscar rápidamente los paquetes asignados a un destinatario
CREATE INDEX IF NOT EXISTS idx_packages_recipient
ON packages(recipient_user_id);

-- Buscar rápidamente el historial de eventos de un paquete
CREATE INDEX IF NOT EXISTS idx_events_package
ON tracking_events(package_id);

-- Consultar fallos de login por usuario + IP y por IP global
CREATE INDEX IF NOT EXISTS idx_login_attempts_user_ip
ON login_attempts(username, ip_address, attempted_at);

CREATE INDEX IF NOT EXISTS idx_login_attempts_ip
ON login_attempts(ip_address, attempted_at);