#iniciamos importando las librerías para gestionar la conexión a la base de datos SQLite de TrackSecure y crea tablas de base de datos basadas en
# schema.sql
import sqlite3
from pathlib import Path
from flask import g, current_app            #g = almacenamiento temporal proporcionado por Flask para algunos datos durante una solicitud de usuario.

                                            #current_app = aplicación Flask que se está ejecutando.

def get_db():
    """para obtener una conexión a la base de datos"""

    #g.db guarda la conexión a la base de datos
    #¿Ya existe g.db? Si no: creamos una nueva conexión. 
    #                 Si sí: usamos la conexión existente
    if "db" not in g:

        db_path = current_app.config["DATABASE"]        #para obtener la path de la base de datos desde la configuración de la aplicación actual de
                                                        # Flask.

        g.db = sqlite3.connect(db_path)                 #se conecta a la base de datos SQLite de la db_path, la abre si existe esta base de datos,
                                                        # si no se la crea. 

        #nos permite leer datos de la base de datos por nombre de columna
        g.db.row_factory = sqlite3.Row

        #activa las restricciones de claves foráneas(foreign keys)
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(exception=None):
    """para cerrar la conexión a la base de datos al finalizar la petición"""

    #elimina de g la conexión a la base de datos, pero antes de eliminar db guarda el valor de esta conexión
    db = g.pop("db", None)                  #None significa: si dentro de g no hay db => retorna None, así que db = None y no un ERROR
    
    if db is not None:                      #comprobamos que si existe conexión. Si sí la cerramos para no tener tantas conexiones a la base de datos
        db.close()                          # abierta que consuma recursos y así evitamos que el servidor falle


def init_db():
    """para crear las tablas de la base de datos"""

    #llama a la función get_db() para obtener la conexión a la base de datos y la guarda en db
    db = get_db()

    #busca en la misma carpeta el archivo con nombre "schema.sql" y guarda su path
    schema_path = Path(__file__).with_name("schema.sql")

    #abrimos schema.sql en modo lectura
    with open(schema_path, "r", encoding="utf-8") as file:

        db.executescript(file.read())           #lee todo el archivo con file.read() y ejecuta todo el archivo script con db.executescript()

    db.commit()                                 #para guardar los cambios hechos en la base de datos tracksecure.db