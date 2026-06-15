import os
import re
import secrets
from functools import wraps
from urllib.parse import urlparse, urljoin

import mysql.connector
from mysql.connector import pooling
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, g, abort, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------------------------
# Configuración general
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "cambia-esta-clave-en-produccion")

# Token público de Mapbox (se inyecta en las plantillas)
MAPBOX_TOKEN = "pk.eyJ1IjoiZmFiaW9mZXJuYW5kZXp2IiwiYSI6ImNtMHR4cm13bDExZ3YyanB1a3hlZ24yOGEifQ.Y9WWOAKkD2UyGy52jGcE9Q"

# Configuración de la base de datos MySQL
DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "port": int(os.environ.get("DB_PORT", 3306)),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASSWORD", "root"),
    "database": os.environ.get("DB_NAME", "hogar_shalom"),
}


def crear_base_si_no_existe():
    """Crea la base de datos si todavía no existe (conectándose sin DB)."""
    config_sin_db = {k: v for k, v in DB_CONFIG.items() if k != "database"}
    conn = mysql.connector.connect(**config_sin_db)
    cursor = conn.cursor()
    cursor.execute(
        f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']} "
        f"CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
    )
    conn.commit()
    cursor.close()
    conn.close()


# Aseguramos que la base de datos exista ANTES de crear el pool
crear_base_si_no_existe()

# Pool de conexiones para no abrir/cerrar conexión en cada request
connection_pool = pooling.MySQLConnectionPool(
    pool_name="shalom_pool",
    pool_size=5,
    autocommit=False,
    **DB_CONFIG,
)


# ---------------------------------------------------------------------------
# Utilidades de base de datos
# ---------------------------------------------------------------------------
def get_db():
    """Obtiene una conexión del pool, reutilizándola durante el request."""
    if "db" not in g:
        g.db = connection_pool.get_connection()
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query_db(query, args=(), one=False, commit=False):
    """Helper para ejecutar consultas de forma segura (parametrizadas)."""
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute(query, args)

    result = None
    if commit:
        db.commit()
        result = cursor.lastrowid  # útil para INSERT
    else:
        rows = cursor.fetchall()
        result = (rows[0] if rows else None) if one else rows

    cursor.close()
    return result


# ---------------------------------------------------------------------------
# Inicialización del esquema y del usuario administrador
# ---------------------------------------------------------------------------
def init_db():
    """Crea las tablas si no existen y un administrador por defecto."""
    db = get_db()
    cursor = db.cursor()

    # Administradores
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS administradores (
            id INT AUTO_INCREMENT PRIMARY KEY,
            usuario VARCHAR(80) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    # Usuarios visitantes (los que se registran para ser voluntarios)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INT AUTO_INCREMENT PRIMARY KEY,
            nombre VARCHAR(120) NOT NULL,
            correo VARCHAR(120) UNIQUE NOT NULL,
            telefono VARCHAR(40),
            password_hash VARCHAR(255) NOT NULL,
            creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    # Convocatorias (publicaciones del admin: "se busca voluntario...")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS convocatorias (
            id INT AUTO_INCREMENT PRIMARY KEY,
            titulo VARCHAR(150) NOT NULL,
            descripcion TEXT NOT NULL,
            lugar VARCHAR(200),
            latitud DOUBLE NOT NULL,
            longitud DOUBLE NOT NULL,
            fecha_evento DATE NULL,
            cupo INT NULL,
            activa TINYINT(1) DEFAULT 1,
            creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    # Suscripciones: un usuario se suscribe a una convocatoria (con un clic)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS suscripciones (
            id INT AUTO_INCREMENT PRIMARY KEY,
            usuario_id INT NOT NULL,
            convocatoria_id INT NOT NULL,
            mensaje TEXT,
            estado ENUM('pendiente', 'aceptada', 'rechazada') DEFAULT 'pendiente',
            creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_usuario_convocatoria (usuario_id, convocatoria_id),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE,
            FOREIGN KEY (convocatoria_id) REFERENCES convocatorias(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    # Mensajes del chat entre usuarios y admin
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mensajes (
            id INT AUTO_INCREMENT PRIMARY KEY,
            suscripcion_id INT NOT NULL,
            remitente_tipo ENUM('usuario', 'admin') NOT NULL,
            remitente_id INT NOT NULL,
            mensaje TEXT NOT NULL,
            leido TINYINT(1) DEFAULT 0,
            creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (suscripcion_id) REFERENCES suscripciones(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    """)

    db.commit()

    # Crear administrador por defecto si no existe ninguno
    cursor.execute("SELECT COUNT(*) FROM administradores;")
    (total,) = cursor.fetchone()
    if total == 0:
        cursor.execute(
            "INSERT INTO administradores (usuario, password_hash) VALUES (%s, %s);",
            ("admin", generate_password_hash("admin123")),
        )
        db.commit()
        print(">> Administrador por defecto creado: usuario='admin', password='admin123'")

    cursor.close()


# Inicializa esquema también cuando la app se ejecuta con `flask run`
with app.app_context():
    init_db()


# ---------------------------------------------------------------------------
# Decoradores y utilidades de seguridad
# ---------------------------------------------------------------------------
def login_admin_requerido(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "admin_id" not in session:
            flash("Debes iniciar sesión como administrador.", "warning")
            return redirect(url_for("login_admin"))
        return f(*args, **kwargs)
    return wrapper


def login_usuario_requerido(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "usuario_id" not in session:
            flash("Debes iniciar sesión para hacer voluntariado.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapper


def es_url_segura(destino):
    """Evita redirecciones abiertas: solo permite URLs del propio sitio."""
    if not destino:
        return False
    ref = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, destino))
    return test.scheme in ("http", "https") and ref.netloc == test.netloc


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------
@app.before_request
def generar_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)


def csrf_valido():
    token = request.form.get("csrf_token")
    return token and token == session.get("csrf_token")


# Inyecta datos comunes en todas las plantillas
@app.context_processor
def inyectar_globales():
    ctx = {
        "mapbox_token": MAPBOX_TOKEN,
        "csrf_token": session.get("csrf_token"),
        "usuario_nombre": session.get("usuario_nombre"),
        "admin_usuario": session.get("admin_usuario"),
        "usuario_mensajes_no_leidos": 0,
        "admin_mensajes_no_leidos": 0,
    }
    if "usuario_id" in session:
        row = query_db(
            """SELECT COUNT(*) AS total FROM mensajes m
               JOIN suscripciones s ON m.suscripcion_id = s.id
               WHERE s.usuario_id = %s AND m.remitente_tipo = 'admin' AND m.leido = 0""",
            (session["usuario_id"],), one=True
        )
        if row:
            ctx["usuario_mensajes_no_leidos"] = row["total"]
    if "admin_id" in session:
        row = query_db(
            """SELECT COUNT(*) AS total FROM mensajes m
               WHERE m.remitente_tipo = 'usuario' AND m.leido = 0""",
            one=True
        )
        if row:
            ctx["admin_mensajes_no_leidos"] = row["total"]
    return ctx


# ---------------------------------------------------------------------------
# Validaciones reutilizables
# ---------------------------------------------------------------------------
RE_CORREO = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$")
RE_TELEFONO = re.compile(r"^[\d\s\+\-]{7,20}$")
RE_PASSWORD = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$")


def errores_registro(nombre, correo, telefono, password, password2):
    errores = []
    if not nombre or len(nombre) < 2:
        errores.append("El nombre debe tener al menos 2 caracteres.")
    if not correo:
        errores.append("El correo es obligatorio.")
    elif not RE_CORREO.match(correo):
        errores.append("El formato del correo no es válido.")
    if telefono and not RE_TELEFONO.match(telefono):
        errores.append("El formato del teléfono no es válido.")
    if not password:
        errores.append("La contraseña es obligatoria.")
    elif password != password2:
        errores.append("Las contraseñas no coinciden.")
    elif not RE_PASSWORD.match(password):
        errores.append(
            "La contraseña debe tener al menos 8 caracteres, "
            "una mayúscula, una minúscula y un número."
        )
    return errores


def errores_convocatoria(titulo, descripcion, latitud, longitud, fecha_evento, cupo):
    errores = []
    if not titulo or len(titulo) < 5:
        errores.append("El título debe tener al menos 5 caracteres.")
    if not descripcion or len(descripcion) < 20:
        errores.append("La descripción debe tener al menos 20 caracteres.")
    if not latitud or not longitud:
        errores.append("Debes seleccionar una ubicación en el mapa.")
    else:
        try:
            lat = float(latitud)
            lng = float(longitud)
            if not (-90 <= lat <= 90) or not (-180 <= lng <= 180):
                errores.append("Las coordenadas no son válidas.")
        except ValueError:
            errores.append("Las coordenadas deben ser números.")
    if fecha_evento:
        from datetime import date
        try:
            partes = fecha_evento.split("-")
            fecha = date(int(partes[0]), int(partes[1]), int(partes[2]))
            if fecha < date.today():
                errores.append("La fecha del evento no puede ser en el pasado.")
        except (ValueError, IndexError):
            errores.append("El formato de la fecha no es válido.")
    if cupo:
        try:
            c = int(cupo)
            if c < 1:
                errores.append("El cupo debe ser al menos 1.")
        except ValueError:
            errores.append("El cupo debe ser un número entero.")
    return errores


# ---------------------------------------------------------------------------
# Rutas públicas
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    if "admin_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/convocatoria/<int:convocatoria_id>")
def ver_convocatoria(convocatoria_id):
    """Detalle de una convocatoria con su mapa."""
    convocatoria = query_db(
        "SELECT * FROM convocatorias WHERE id = %s AND activa = 1;",
        (convocatoria_id,),
        one=True,
    )
    if not convocatoria:
        flash("La convocatoria no existe o no está disponible.", "warning")
        return redirect(url_for("index"))

    ya_suscrito = False
    if "usuario_id" in session:
        existe = query_db(
            "SELECT id FROM suscripciones WHERE usuario_id = %s AND convocatoria_id = %s;",
            (session["usuario_id"], convocatoria_id),
            one=True,
        )
        ya_suscrito = existe is not None

    return render_template(
        "convocatoria.html",
        convocatoria=convocatoria,
        ya_suscrito=ya_suscrito,
    )


@app.route("/voluntariado")
@login_usuario_requerido
def voluntariado():
    """Página de voluntariado: lista de convocatorias activas para suscribirse.
    Requiere haber iniciado sesión (si no, redirige al login)."""
    convocatorias = query_db(
        "SELECT * FROM convocatorias WHERE activa = 1 ORDER BY creado_en DESC;"
    )

    filas = query_db(
        "SELECT convocatoria_id FROM suscripciones WHERE usuario_id = %s;",
        (session["usuario_id"],),
    )
    suscritas_ids = {f["convocatoria_id"] for f in filas}

    return render_template(
        "voluntariado.html",
        convocatorias=convocatorias,
        suscritas_ids=suscritas_ids,
    )


# ---------------------------------------------------------------------------
# Registro / login de USUARIOS (visitantes)
# ---------------------------------------------------------------------------
@app.route("/registro", methods=["GET", "POST"])
def registro():
    if "usuario_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        nombre = request.form.get("nombre", "").strip()
        correo = request.form.get("correo", "").strip().lower()
        telefono = request.form.get("telefono", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")

        errores = errores_registro(nombre, correo, telefono, password, password2)
        if errores:
            for e in errores:
                flash(e, "danger")
            return render_template("registro.html",
                                   nombre=nombre, correo=correo, telefono=telefono)

        existe = query_db(
            "SELECT id FROM usuarios WHERE correo = %s;", (correo,), one=True
        )
        if existe:
            flash("Ese correo ya está registrado. Inicia sesión.", "warning")
            return redirect(url_for("login"))

        query_db(
            """INSERT INTO usuarios (nombre, correo, telefono, password_hash)
               VALUES (%s, %s, %s, %s);""",
            (nombre, correo, telefono, generate_password_hash(password)),
            commit=True,
        )
        flash("Cuenta creada correctamente. Ya puedes iniciar sesión.", "success")
        return redirect(url_for("login"))

    return render_template("registro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "usuario_id" in session or "admin_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        identificador = request.form.get("identificador", "").strip().lower()
        password = request.form.get("password", "")
        destino = request.form.get("next", "")

        usuario = query_db(
            "SELECT * FROM usuarios WHERE correo = %s;", (identificador,), one=True
        )
        if usuario and check_password_hash(usuario["password_hash"], password):
            session["usuario_id"] = usuario["id"]
            session["usuario_nombre"] = usuario["nombre"]
            flash(f"Bienvenido(a), {usuario['nombre']}.", "success")
            if es_url_segura(destino):
                return redirect(destino)
            return redirect(url_for("index"))

        admin = query_db(
            "SELECT * FROM administradores WHERE usuario = %s;", (identificador,), one=True
        )
        if admin and check_password_hash(admin["password_hash"], password):
            session["admin_id"] = admin["id"]
            session["admin_usuario"] = admin["usuario"]
            flash(f"Sesión de administrador iniciada. Bienvenido, {admin['usuario']}.", "success")
            return redirect(url_for("dashboard"))

        flash(
            "Credenciales incorrectas. Revisá tu usuario/correo y contraseña "
            "(fijate si tenés Bloq Mayús activado).",
            "danger"
        )
        return render_template(
            "login.html",
            next=destino,
            identificador=identificador,
        )

    destino = request.args.get("next", "")
    return render_template("login.html", next=destino)


@app.route("/logout")
def logout():
    session.pop("usuario_id", None)
    session.pop("usuario_nombre", None)
    session.pop("admin_id", None)
    session.pop("admin_usuario", None)
    flash("Sesión cerrada.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Suscripciones del USUARIO
# ---------------------------------------------------------------------------
@app.route("/suscribirse/<int:convocatoria_id>", methods=["POST"])
@login_usuario_requerido
def suscribirse(convocatoria_id):
    """El usuario se suscribe a una convocatoria con un clic."""
    convocatoria = query_db(
        "SELECT id FROM convocatorias WHERE id = %s AND activa = 1;",
        (convocatoria_id,),
        one=True,
    )
    if not convocatoria:
        flash("La convocatoria no está disponible.", "warning")
        return redirect(url_for("voluntariado"))

    # ¿Ya está suscrito?
    existe = query_db(
        "SELECT id FROM suscripciones WHERE usuario_id = %s AND convocatoria_id = %s;",
        (session["usuario_id"], convocatoria_id),
        one=True,
    )
    if existe:
        flash("Ya estabas suscrito a esta convocatoria.", "info")
        return redirect(url_for("ver_convocatoria", convocatoria_id=convocatoria_id))

    mensaje = request.form.get("mensaje", "").strip()
    query_db(
        """INSERT INTO suscripciones (usuario_id, convocatoria_id, mensaje)
           VALUES (%s, %s, %s);""",
        (session["usuario_id"], convocatoria_id, mensaje),
        commit=True,
    )
    flash("Te suscribiste correctamente. El administrador revisará tu solicitud.", "success")
    return redirect(url_for("ver_convocatoria", convocatoria_id=convocatoria_id))


@app.route("/desuscribirse/<int:convocatoria_id>", methods=["POST"])
@login_usuario_requerido
def desuscribirse(convocatoria_id):
    """El usuario cancela su suscripción."""
    query_db(
        "DELETE FROM suscripciones WHERE usuario_id = %s AND convocatoria_id = %s;",
        (session["usuario_id"], convocatoria_id),
        commit=True,
    )
    flash("Cancelaste tu suscripción.", "info")
    return redirect(url_for("mis_suscripciones"))


@app.route("/mis-suscripciones")
@login_usuario_requerido
def mis_suscripciones():
    """Historial de convocatorias a las que el usuario se ha suscrito."""
    suscripciones = query_db(
        """SELECT s.id, s.estado, s.creado_en, s.mensaje,
                  c.id AS convocatoria_id, c.titulo, c.descripcion,
                  c.lugar, c.fecha_evento, c.activa
           FROM suscripciones s
           JOIN convocatorias c ON s.convocatoria_id = c.id
           WHERE s.usuario_id = %s
           ORDER BY s.creado_en DESC;""",
        (session["usuario_id"],),
    )
    return render_template("mis_suscripciones.html", suscripciones=suscripciones)


# ---------------------------------------------------------------------------
# Chat entre usuarios y administrador
# ---------------------------------------------------------------------------
@app.route("/chat")
@login_usuario_requerido
def mis_chats():
    """Lista de conversaciones del usuario."""
    conversaciones = query_db(
        """SELECT s.id, s.estado, c.titulo AS convocatoria_titulo, c.fecha_evento,
                  (SELECT mensaje FROM mensajes WHERE suscripcion_id = s.id
                   ORDER BY creado_en DESC LIMIT 1) AS ultimo_mensaje,
                  (SELECT creado_en FROM mensajes WHERE suscripcion_id = s.id
                   ORDER BY creado_en DESC LIMIT 1) AS ultima_actividad,
                  (SELECT COUNT(*) FROM mensajes WHERE suscripcion_id = s.id
                   AND remitente_tipo = 'admin' AND leido = 0) AS no_leidos
           FROM suscripciones s
           JOIN convocatorias c ON s.convocatoria_id = c.id
           WHERE s.usuario_id = %s
           ORDER BY ultima_actividad DESC""",
        (session["usuario_id"],),
    )
    return render_template("chat.html", conversaciones=conversaciones)


@app.route("/chat/<int:suscripcion_id>")
@login_usuario_requerido
def ver_chat(suscripcion_id):
    """Chat con el admin para una suscripción específica."""
    conv = query_db(
        """SELECT s.id, s.estado, c.titulo AS convocatoria_titulo
           FROM suscripciones s
           JOIN convocatorias c ON s.convocatoria_id = c.id
           WHERE s.id = %s AND s.usuario_id = %s""",
        (suscripcion_id, session["usuario_id"]), one=True
    )
    if not conv:
        abort(404)
    # Marcar mensajes del admin como leídos
    query_db(
        """UPDATE mensajes SET leido = 1
           WHERE suscripcion_id = %s AND remitente_tipo = 'admin' AND leido = 0""",
        (suscripcion_id,), commit=True
    )
    return render_template("chat_conversacion.html", conv=conv)


@app.route("/api/chat/<int:suscripcion_id>/mensajes")
@login_usuario_requerido
def api_chat_mensajes(suscripcion_id):
    """Devuelve los mensajes en JSON para polling."""
    # Verificar que la suscripción pertenezca al usuario
    conv = query_db(
        "SELECT id FROM suscripciones WHERE id = %s AND usuario_id = %s",
        (suscripcion_id, session["usuario_id"]), one=True
    )
    if not conv:
        return jsonify(error="No autorizado"), 403
    mensajes = query_db(
        """SELECT id, remitente_tipo, mensaje,
                  DATE_FORMAT(creado_en, '%%d/%%m %%H:%%i') AS hora
           FROM mensajes WHERE suscripcion_id = %s
           ORDER BY creado_en ASC""",
        (suscripcion_id,),
    )
    return jsonify(mensajes=mensajes)


@app.route("/api/chat/enviar", methods=["POST"])
@login_usuario_requerido
def api_enviar_mensaje():
    """Envía un mensaje como usuario."""
    if not csrf_valido():
        return jsonify(error="CSRF inválido"), 403
    suscripcion_id = request.form.get("suscripcion_id", type=int)
    mensaje = request.form.get("mensaje", "").strip()
    if not suscripcion_id or not mensaje:
        return jsonify(error="Faltan datos"), 400
    conv = query_db(
        "SELECT id FROM suscripciones WHERE id = %s AND usuario_id = %s",
        (suscripcion_id, session["usuario_id"]), one=True
    )
    if not conv:
        return jsonify(error="No autorizado"), 403
    query_db(
        """INSERT INTO mensajes (suscripcion_id, remitente_tipo, remitente_id, mensaje)
           VALUES (%s, 'usuario', %s, %s)""",
        (suscripcion_id, session["usuario_id"], mensaje), commit=True
    )
    return jsonify(ok=True)


@app.route("/api/chat/<int:suscripcion_id>/leer", methods=["POST"])
@login_usuario_requerido
def api_chat_leer(suscripcion_id):
    """Marca mensajes del admin como leídos."""
    query_db(
        """UPDATE mensajes SET leido = 1
           WHERE suscripcion_id = %s AND remitente_tipo = 'admin' AND leido = 0""",
        (suscripcion_id,), commit=True
    )
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Chat del administrador
# ---------------------------------------------------------------------------
@app.route("/admin/chat")
@login_admin_requerido
def admin_chats():
    """Lista de conversaciones del admin."""
    conversaciones = query_db(
        """SELECT s.id, s.estado, c.titulo AS convocatoria_titulo,
                  u.nombre AS usuario_nombre, u.correo, u.telefono,
                  (SELECT mensaje FROM mensajes WHERE suscripcion_id = s.id
                   ORDER BY creado_en DESC LIMIT 1) AS ultimo_mensaje,
                  (SELECT creado_en FROM mensajes WHERE suscripcion_id = s.id
                   ORDER BY creado_en DESC LIMIT 1) AS ultima_actividad,
                  (SELECT COUNT(*) FROM mensajes WHERE suscripcion_id = s.id
                   AND remitente_tipo = 'usuario' AND leido = 0) AS no_leidos
           FROM suscripciones s
           JOIN convocatorias c ON s.convocatoria_id = c.id
           JOIN usuarios u ON s.usuario_id = u.id
           ORDER BY ultima_actividad DESC""",
    )
    return render_template("admin/chat.html", conversaciones=conversaciones)


@app.route("/admin/chat/<int:suscripcion_id>")
@login_admin_requerido
def admin_ver_chat(suscripcion_id):
    """Admin ve el chat de una suscripción."""
    conv = query_db(
        """SELECT s.id, s.estado, c.titulo AS convocatoria_titulo,
                  u.nombre AS usuario_nombre, u.correo
           FROM suscripciones s
           JOIN convocatorias c ON s.convocatoria_id = c.id
           JOIN usuarios u ON s.usuario_id = u.id
           WHERE s.id = %s""",
        (suscripcion_id,), one=True
    )
    if not conv:
        abort(404)
    query_db(
        """UPDATE mensajes SET leido = 1
           WHERE suscripcion_id = %s AND remitente_tipo = 'usuario' AND leido = 0""",
        (suscripcion_id,), commit=True
    )
    return render_template("admin/chat_conversacion.html", conv=conv)


@app.route("/api/admin/chat/<int:suscripcion_id>/mensajes")
@login_admin_requerido
def admin_api_chat_mensajes(suscripcion_id):
    """Devuelve mensajes en JSON para polling (admin)."""
    mensajes = query_db(
        """SELECT id, remitente_tipo, mensaje,
                  DATE_FORMAT(creado_en, '%%d/%%m %%H:%%i') AS hora
           FROM mensajes WHERE suscripcion_id = %s
           ORDER BY creado_en ASC""",
        (suscripcion_id,),
    )
    return jsonify(mensajes=mensajes)


@app.route("/api/admin/chat/enviar", methods=["POST"])
@login_admin_requerido
def admin_api_enviar_mensaje():
    """Admin envía un mensaje."""
    if not csrf_valido():
        return jsonify(error="CSRF inválido"), 403
    suscripcion_id = request.form.get("suscripcion_id", type=int)
    mensaje = request.form.get("mensaje", "").strip()
    if not suscripcion_id or not mensaje:
        return jsonify(error="Faltan datos"), 400
    query_db(
        """INSERT INTO mensajes (suscripcion_id, remitente_tipo, remitente_id, mensaje)
           VALUES (%s, 'admin', %s, %s)""",
        (suscripcion_id, session["admin_id"], mensaje), commit=True
    )
    return jsonify(ok=True)


@app.route("/api/admin/chat/<int:suscripcion_id>/leer", methods=["POST"])
@login_admin_requerido
def admin_api_chat_leer(suscripcion_id):
    """Marca mensajes del usuario como leídos."""
    query_db(
        """UPDATE mensajes SET leido = 1
           WHERE suscripcion_id = %s AND remitente_tipo = 'usuario' AND leido = 0""",
        (suscripcion_id,), commit=True
    )
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Autenticación del ADMINISTRADOR
# ---------------------------------------------------------------------------
@app.route("/admin/login")
def login_admin():
    return redirect(url_for("login"))


@app.route("/admin/logout")
def logout_admin():
    session.pop("admin_id", None)
    session.pop("admin_usuario", None)
    flash("Sesión de administrador cerrada.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Panel del ADMINISTRADOR
# ---------------------------------------------------------------------------
@app.route("/admin")
@login_admin_requerido
def dashboard():
    """Panel principal: suscripciones recibidas + convocatorias publicadas."""
    suscripciones = query_db(
        """SELECT s.id, s.estado, s.mensaje, s.creado_en,
                  u.nombre AS usuario_nombre, u.correo, u.telefono,
                  c.titulo AS convocatoria_titulo
           FROM suscripciones s
           JOIN usuarios u ON s.usuario_id = u.id
           JOIN convocatorias c ON s.convocatoria_id = c.id
           ORDER BY s.creado_en DESC;"""
    )
    convocatorias = query_db(
        """SELECT c.*,
                  (SELECT COUNT(*) FROM suscripciones s WHERE s.convocatoria_id = c.id)
                  AS total_suscritos
           FROM convocatorias c
           ORDER BY c.creado_en DESC;"""
    )
    no_leidos = query_db(
        "SELECT COUNT(*) AS total FROM mensajes WHERE remitente_tipo = 'usuario' AND leido = 0",
        one=True
    )["total"]
    total_postulaciones = len(suscripciones)
    pendientes = sum(1 for s in suscripciones if s["estado"] == "pendiente")
    activas = sum(1 for c in convocatorias if c["activa"])
    total_convocatorias = len(convocatorias)
    # Mensajes no leídos por suscripción para mostrarlos en el dashboard
    for s in suscripciones:
        row = query_db(
            "SELECT COUNT(*) AS total FROM mensajes WHERE suscripcion_id = %s AND remitente_tipo = 'usuario' AND leido = 0",
            (s["id"],), one=True
        )
        s["chat_no_leidos"] = row["total"] if row else 0
    return render_template(
        "admin/dashboard.html",
        suscripciones=suscripciones,
        convocatorias=convocatorias,
        total_postulaciones=total_postulaciones,
        pendientes=pendientes,
        activas=activas,
        total_convocatorias=total_convocatorias,
        admin_no_leidos=no_leidos,
    )


@app.route("/admin/suscripcion/<int:suscripcion_id>/estado", methods=["POST"])
@login_admin_requerido
def cambiar_estado_suscripcion(suscripcion_id):
    """Aceptar o rechazar la suscripción de un voluntario."""
    if not csrf_valido():
        abort(403)

    nuevo_estado = request.form.get("estado")
    if nuevo_estado not in ("pendiente", "aceptada", "rechazada"):
        flash("Estado no válido.", "danger")
        return redirect(url_for("dashboard"))

    query_db(
        "UPDATE suscripciones SET estado = %s WHERE id = %s;",
        (nuevo_estado, suscripcion_id),
        commit=True,
    )
    flash("Estado de la suscripción actualizado.", "success")
    return redirect(url_for("dashboard"))


@app.route("/admin/convocatoria/nueva", methods=["GET", "POST"])
@login_admin_requerido
def nueva_convocatoria():
    """Publicar una nueva convocatoria con coordenadas (mapa)."""
    if request.method == "POST":
        if not csrf_valido():
            abort(403)

        titulo = request.form.get("titulo", "").strip()
        descripcion = request.form.get("descripcion", "").strip()
        lugar = request.form.get("lugar", "").strip()
        latitud = request.form.get("latitud", "").strip()
        longitud = request.form.get("longitud", "").strip()
        fecha_evento = request.form.get("fecha_evento") or None
        cupo = request.form.get("cupo", "").strip()

        errores = errores_convocatoria(titulo, descripcion, latitud, longitud, fecha_evento, cupo)
        if errores:
            for e in errores:
                flash(e, "danger")
            return render_template("admin/convocatoria_form.html",
                                   titulo=titulo, descripcion=descripcion,
                                   lugar=lugar, latitud=latitud, longitud=longitud,
                                   fecha_evento=fecha_evento, cupo=cupo)

        lat_val = float(latitud)
        lng_val = float(longitud)
        cupo_val = int(cupo) if cupo else None

        query_db(
            """INSERT INTO convocatorias
               (titulo, descripcion, lugar, latitud, longitud, fecha_evento, cupo)
               VALUES (%s, %s, %s, %s, %s, %s, %s);""",
            (titulo, descripcion, lugar, lat_val, lng_val, fecha_evento, cupo_val),
            commit=True,
        )
        flash("Convocatoria publicada correctamente.", "success")
        return redirect(url_for("dashboard"))

    return render_template("admin/convocatoria_form.html")


@app.route("/admin/convocatoria/<int:convocatoria_id>/toggle", methods=["POST"])
@login_admin_requerido
def toggle_convocatoria(convocatoria_id):
    """Activa o desactiva una convocatoria."""
    if not csrf_valido():
        abort(403)

    query_db(
        "UPDATE convocatorias SET activa = NOT activa WHERE id = %s;",
        (convocatoria_id,),
        commit=True,
    )
    flash("Estado de la convocatoria actualizado.", "success")
    return redirect(url_for("dashboard"))


@app.route("/admin/convocatoria/<int:convocatoria_id>/eliminar", methods=["POST"])
@login_admin_requerido
def eliminar_convocatoria(convocatoria_id):
    """Elimina una convocatoria (y sus suscripciones en cascada)."""
    if not csrf_valido():
        abort(403)

    query_db(
        "DELETE FROM convocatorias WHERE id = %s;",
        (convocatoria_id,),
        commit=True,
    )
    flash("Convocatoria eliminada.", "info")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Arranque
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(debug=True)