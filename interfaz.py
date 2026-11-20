import hmac
import secrets
import sqlite3
import tkinter as tk
from tkinter import ttk

# Reutiliza la configuración, la base de datos y el hash de autentication.py
import authentication as auth


def normalizar_usuario(username):
    return username.strip().casefold()


def validar_password(password):
    """Devuelve un mensaje de error, o None si la contraseña es válida."""
    if len(password) < 9:
        return "La contraseña debe tener al menos 9 caracteres."
    if not any(c.isupper() for c in password):
        return "La contraseña debe contener al menos una mayúscula."
    if not any(c.islower() for c in password):
        return "La contraseña debe contener al menos una minúscula."
    if not any(c.isdigit() for c in password):
        return "La contraseña debe contener al menos un número."
    return None


def registrar(username, password):
    """Devuelve (ok, mensaje)."""
    username = normalizar_usuario(username)
    if not username:
        return False, "El nombre de usuario no puede estar vacío."

    error = validar_password(password)
    if error:
        return False, error

    salt = secrets.token_bytes(auth.SALT_SIZE)
    password_hash = auth.generar_hash(password, salt, auth.ITERATIONS)

    conn = auth.conectar_base_dato()
    try:
        conn.execute(
            "INSERT INTO usuarios (username, salt, password_hash, iterations) "
            "VALUES (?, ?, ?, ?)",
            (username, salt, password_hash, auth.ITERATIONS),
        )
        conn.commit()
        return True, "Usuario registrado correctamente."
    except sqlite3.IntegrityError:
        return False, "El nombre de usuario ya existe."
    finally:
        conn.close()


def iniciar_sesion(username, password):
    """Devuelve (ok, mensaje)."""
    username = normalizar_usuario(username)

    conn = auth.conectar_base_dato()
    try:
        fila = conn.execute(
            "SELECT salt, password_hash, iterations FROM usuarios WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        conn.close()

    # Mensaje genérico para no revelar qué usuarios existen
    if fila is None:
        return False, "Usuario o contraseña incorrectos."

    salt, hash_guardado, iterations = fila
    hash_calculado = auth.generar_hash(password, salt, iterations)

    if hmac.compare_digest(hash_calculado, hash_guardado):
        return True, "Autenticación correcta."
    return False, "Usuario o contraseña incorrectos."


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Sistema de seguimiento seguro de paquetes")
        self.geometry("420x360")
        self.resizable(False, False)

        self.var_user = tk.StringVar()
        self.var_pass = tk.StringVar()
        self.var_mostrar = tk.BooleanVar(value=False)
        self.var_estado = tk.StringVar()

        self.frame_login = ttk.Frame(self, padding=24)
        self.frame_home = ttk.Frame(self, padding=24)

        self._construir_login()
        self._construir_home()
        self.mostrar_login()

    # ---------- Pantalla de acceso ----------
    def _construir_login(self):
        f = self.frame_login

        ttk.Label(f, text="Sistema de seguimiento\nseguro de paquetes",
                  font=("Segoe UI", 15, "bold"), justify="center").pack(pady=(0, 18))

        ttk.Label(f, text="Nombre de usuario").pack(anchor="w")
        self.entry_user = ttk.Entry(f, textvariable=self.var_user, width=40)
        self.entry_user.pack(pady=(2, 10), fill="x")

        ttk.Label(f, text="Contraseña").pack(anchor="w")
        self.entry_pass = ttk.Entry(f, textvariable=self.var_pass, show="•", width=40)
        self.entry_pass.pack(pady=(2, 4), fill="x")

        ttk.Checkbutton(f, text="Mostrar contraseña", variable=self.var_mostrar,
                        command=self._alternar_password).pack(anchor="w", pady=(0, 6))

        ttk.Label(f, text="Mínimo 9 caracteres, con mayúscula, minúscula y número.",
                  foreground="gray", font=("Segoe UI", 8)).pack(anchor="w", pady=(0, 12))

        botones = ttk.Frame(f)
        botones.pack(fill="x")
        ttk.Button(botones, text="Iniciar sesión",
                   command=self.on_login).pack(side="left", expand=True, fill="x", padx=(0, 4))
        ttk.Button(botones, text="Registrar usuario",
                   command=self.on_registrar).pack(side="left", expand=True, fill="x", padx=(4, 0))

        self.label_estado = ttk.Label(f, textvariable=self.var_estado,
                                      wraplength=360, justify="center")
        self.label_estado.pack(pady=14)

        self.entry_user.bind("<Return>", lambda e: self.entry_pass.focus())
        self.entry_pass.bind("<Return>", lambda e: self.on_login())

    def _alternar_password(self):
        self.entry_pass.config(show="" if self.var_mostrar.get() else "•")

    def _estado(self, mensaje, ok):
        self.var_estado.set(mensaje)
        self.label_estado.config(foreground="#1a7f37" if ok else "#c62828")

    def on_login(self):
        ok, msg = iniciar_sesion(self.var_user.get(), self.var_pass.get())
        if ok:
            self.mostrar_home(normalizar_usuario(self.var_user.get()))
        else:
            self._estado(msg, False)

    def on_registrar(self):
        ok, msg = registrar(self.var_user.get(), self.var_pass.get())
        self._estado(msg, ok)
        if ok:
            self.var_pass.set("")

    # ---------- Pantalla de bienvenida ----------
    def _construir_home(self):
        f = self.frame_home
        self.label_bienvenida = ttk.Label(f, text="", font=("Segoe UI", 15, "bold"),
                                          justify="center")
        self.label_bienvenida.pack(pady=(40, 10))
        ttk.Label(f, text="Has iniciado sesión correctamente.").pack(pady=(0, 30))
        ttk.Button(f, text="Cerrar sesión", command=self.mostrar_login).pack()

    def mostrar_login(self):
        self.frame_home.pack_forget()
        self.var_user.set("")
        self.var_pass.set("")
        self.var_estado.set("")
        self.frame_login.pack(fill="both", expand=True)
        self.entry_user.focus()

    def mostrar_home(self, usuario):
        self.frame_login.pack_forget()
        self.label_bienvenida.config(text=f"Bienvenido, {usuario}")
        self.frame_home.pack(fill="both", expand=True)


if __name__ == "__main__":
    App().mainloop()