import html
import os
import re
import secrets
import sqlite3
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "public"
DB_PATH = DATA_DIR / "security_portal_py.db"
PORT = int(os.environ.get("PORT", "5050"))
SESSION_COOKIE = "login_soc_session"
SESSIONS = {}
ALLOWED_EMAIL_DOMAINS = [
    "gmail.com",
    "hotmail.com",
    "outlook.com",
    "yahoo.com",
    "live.com",
    "icloud.com",
    "itla.edu.do",
]
ALLOWED_EMAIL_DOMAINS_TEXT = ", ".join(ALLOWED_EMAIL_DOMAINS)
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
CASE_CODE_REGEX = re.compile(r"^[A-Z]{2,5}-\d{4}-\d{3}$")
SHA256_REGEX = re.compile(r"^[A-Fa-f0-9]{64}$")


def init_db():
    DATA_DIR.mkdir(exist_ok=True)
    with sqlite3.connect(DB_PATH) as connection:
        cursor = connection.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              full_name TEXT NOT NULL,
              email TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL,
              role TEXT NOT NULL DEFAULT 'analyst',
              created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_records (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              user_id INTEGER NOT NULL,
              case_code TEXT NOT NULL,
              evidence_name TEXT NOT NULL,
              evidence_type TEXT NOT NULL,
              chain_level TEXT NOT NULL,
              sha256_hash TEXT NOT NULL,
              storage_zone TEXT NOT NULL,
              integrity_status TEXT NOT NULL,
              notes TEXT NOT NULL,
              created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
              FOREIGN KEY (user_id) REFERENCES users(id)
            )
            """
        )
        connection.commit()


def run_query(sql, params=(), fetchone=False, fetchall=False):
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(sql, params)
        connection.commit()

        if fetchone:
            return cursor.fetchone()
        if fetchall:
            return cursor.fetchall()
        return cursor.lastrowid


def hash_password(password):
    import hashlib

    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120000)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password, stored_value):
    import hashlib

    try:
        salt, digest = stored_value.split("$", 1)
    except ValueError:
        return False

    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        120000,
    ).hex()
    return secrets.compare_digest(candidate, digest)


def escape(value):
    return html.escape(str(value), quote=True)


def get_email_validation_error(email):
    normalized_email = (email or "").strip().lower()

    if not EMAIL_REGEX.fullmatch(normalized_email):
        return "Ingresa un correo electronico valido."

    domain = normalized_email.rsplit("@", 1)[1]
    if domain not in ALLOWED_EMAIL_DOMAINS:
        return f"Solo se permiten correos con dominios conocidos: {ALLOWED_EMAIL_DOMAINS_TEXT}."

    return None


def get_case_code_error(case_code):
    normalized = (case_code or "").strip().upper()

    if not CASE_CODE_REGEX.fullmatch(normalized):
        return "El codigo del caso debe usar el formato SOC-2026-001."

    return None


def get_sha256_error(sha256_hash):
    normalized = (sha256_hash or "").strip().lower()

    if not SHA256_REGEX.fullmatch(normalized):
        return "El hash SHA-256 debe tener 64 caracteres hexadecimales."

    return None


def render_layout(title, body, body_class):
    return f"""<!DOCTYPE html>
<html lang="es">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>{escape(title)}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link
      href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=JetBrains+Mono:wght@400;600&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="/static/styles.css" />
  </head>
  <body class="{escape(body_class)}">
    {body}
    <script src="/static/app.js"></script>
  </body>
</html>
"""


def render_message(kind, message):
    if not message:
        return ""
    return f'<div class="message {escape(kind)}">{escape(message)}</div>'


def render_index_page(messages):
    auth_error = messages.get("auth_error")
    auth_success = messages.get("auth_success")
    login_password_server_error = "Contrasena incorrecta." if auth_error == "Credenciales invalidas." else ""

    body = f"""
    <div class="grid-background"></div>
    <main class="landing-shell landing-shell-compact">
      <section class="auth-panel">
        <div class="auth-card">
          <div class="terminal-head">
            <span></span>
            <span></span>
            <span></span>
          </div>

          <div class="auth-brand">
            <p class="eyebrow">CRAZY ROOM</p>
            <h1>Crazy room</h1>
            <p class="subtle-copy">
              Inicia sesion o crea tu cuenta para entrar a la experiencia.
            </p>
          </div>

          {render_message("error", auth_error)}
          {render_message("success", auth_success)}

          <div class="tabs">
            <button class="tab-button active" data-tab-target="login">Iniciar sesion</button>
            <button class="tab-button" data-tab-target="register">Crear cuenta</button>
          </div>

          <div class="tab-pane active" id="login">
            <h2>Iniciar sesion</h2>
            <form action="/login" method="POST" class="validated-form" novalidate>
              <label>
                Correo autorizado
                <input
                  type="email"
                  name="email"
                  placeholder="analista@empresa.com"
                  data-feedback-id="login-email"
                  data-allowed-domains="{escape(ALLOWED_EMAIL_DOMAINS_TEXT)}"
                  required
                />
                <small class="field-hint is-neutral" data-email-feedback="login-email">
                  Correo electronico invalido o no permitido.
                </small>
              </label>
              <label>
                Contrasena
                <input
                  type="password"
                  name="password"
                  placeholder="Minimo 8 caracteres"
                  data-password-id="login-password"
                  data-server-error="{escape(login_password_server_error)}"
                  minlength="8"
                  required
                />
                <small class="field-hint is-neutral" data-password-feedback="login-password">
                  Contrasena invalida. Debe tener al menos 8 caracteres.
                </small>
                <ul class="validation-checklist" data-password-checklist="login-password">
                  <li class="is-pending" data-rule="min-length">Debe tener 8 caracteres.</li>
                </ul>
              </label>
              <button type="submit" class="primary-button" disabled>Entrar a Crazy room</button>
            </form>
          </div>

          <div class="tab-pane" id="register">
            <h2>Crear cuenta</h2>
            <form action="/register" method="POST" class="validated-form" novalidate>
              <label>
                Nombre completo
                <input
                  type="text"
                  name="fullName"
                  placeholder="Tu nombre"
                  minlength="4"
                  data-name-feedback-id="register-name"
                  required
                />
                <small class="field-hint is-neutral" data-name-feedback="register-name">
                  Debe tener al menos 4 caracteres.
                </small>
              </label>
              <label>
                Correo electronico
                <input
                  type="email"
                  name="email"
                  placeholder="correo@empresa.com"
                  data-feedback-id="register-email"
                  data-allowed-domains="{escape(ALLOWED_EMAIL_DOMAINS_TEXT)}"
                  required
                />
                <small class="field-hint is-neutral" data-email-feedback="register-email">
                  Correo electronico invalido o no permitido.
                </small>
              </label>
              <label>
                Contrasena
                <input
                  type="password"
                  name="password"
                  placeholder="Usa 8 o mas caracteres"
                  data-password-id="register-password"
                  minlength="8"
                  required
                />
                <small class="field-hint is-neutral" data-password-feedback="register-password">
                  Contrasena invalida. Debe tener al menos 8 caracteres.
                </small>
                <ul class="validation-checklist" data-password-checklist="register-password">
                  <li class="is-pending" data-rule="min-length">Debe tener 8 caracteres.</li>
                  <li class="is-pending" data-rule="matches">Las contrasenas deben coincidir.</li>
                </ul>
              </label>
              <label>
                Confirmar contrasena
                <input
                  type="password"
                  name="confirmPassword"
                  placeholder="Repite tu contrasena"
                  data-password-confirm="register-password"
                  minlength="8"
                  required
                />
                <small class="field-hint is-neutral" data-confirm-feedback="register-password">
                  Las contrasenas deben coincidir.
                </small>
              </label>
              <button type="submit" class="primary-button" disabled>Crear acceso</button>
            </form>
          </div>
        </div>
      </section>
    </main>
    """
    return render_layout("Crazy room | Login", body, "landing-body")


def build_summary(evidence_records):
    total = len(evidence_records)
    verified = sum(1 for item in evidence_records if item["integrity_status"] == "Verificada")
    critical = sum(1 for item in evidence_records if item["chain_level"] == "Critica")
    last_case = evidence_records[0]["case_code"] if evidence_records else "Sin casos"

    return {
        "total": total,
        "verified": verified,
        "critical": critical,
        "last_case": last_case,
    }


def render_summary(summary):
    return f"""
    <section class="stats-grid">
      <article class="glass-card stat-card">
        <p class="eyebrow">TOTAL</p>
        <h2 class="stat-value">{summary["total"]}</h2>
        <p class="stat-label">Evidencias registradas</p>
      </article>
      <article class="glass-card stat-card">
        <p class="eyebrow">INTEGRIDAD</p>
        <h2 class="stat-value">{summary["verified"]}</h2>
        <p class="stat-label">Hashes verificados</p>
      </article>
      <article class="glass-card stat-card">
        <p class="eyebrow">NIVEL</p>
        <h2 class="stat-value">{summary["critical"]}</h2>
        <p class="stat-label">Custodias criticas</p>
      </article>
      <article class="glass-card stat-card">
        <p class="eyebrow">ULTIMO CASO</p>
        <h2 class="stat-value stat-case">{escape(summary["last_case"])}</h2>
        <p class="stat-label">Codigo mas reciente</p>
      </article>
    </section>
    """


def render_evidence_items(evidence_records):
    if not evidence_records:
        return """
        <div class="empty-state">
          <h3>Sin evidencias todavia</h3>
          <p>Registra tu primera pieza forense para poblar la base de datos y demostrar trazabilidad.</p>
        </div>
        """

    items = []
    for item in evidence_records:
        shortened_hash = f'{item["sha256_hash"][:16]}...{item["sha256_hash"][-16:]}'
        items.append(
            f"""
            <article class="report-item vault-item">
              <div class="vault-item-head">
                <span class="case-pill">{escape(item["case_code"])}</span>
                <span class="badge">{escape(item["integrity_status"])}</span>
              </div>
              <h3>{escape(item["evidence_name"])}</h3>
              <p class="vault-meta">{escape(item["evidence_type"])} • {escape(item["chain_level"])} • {escape(item["storage_zone"])}</p>
              <p class="hash-line"><strong>SHA-256:</strong> <span class="mono">{escape(shortened_hash)}</span></p>
              <p>{escape(item["notes"])}</p>
              <div class="report-meta">
                <span>Registrado por: {escape(item["full_name"])}</span>
                <span>{escape(item["created_at"])}</span>
              </div>
            </article>
            """
        )

    return '<div class="report-list vault-list">' + "".join(items) + "</div>"


def render_dashboard(user, evidence_records, messages):
    form_error = messages.get("form_error")
    auth_success = messages.get("auth_success")
    summary = build_summary(evidence_records)
    body = f"""
    <div class="dashboard-grid"></div>
    <main class="dashboard-shell">
      <section class="topbar">
        <div>
          <p class="eyebrow">BOVEDA FORENSE ACTIVA</p>
          <h1>Cadena de Custodia Digital</h1>
          <p class="subtle-copy">
            Bienvenido, <strong>{escape(user["full_name"])}</strong>. Aqui puedes registrar piezas
            forenses, controlar su hash de integridad y mantener evidencia persistente para cada caso.
          </p>
        </div>
        <form action="/logout" method="POST">
          <button type="submit" class="ghost-button">Cerrar sesion</button>
        </form>
      </section>

      {render_message("success", auth_success)}
      {render_message("error", form_error)}
      {render_summary(summary)}

      <section class="dashboard-layout">
        <article class="glass-card vault-form-card">
          <div class="section-heading">
            <p class="eyebrow">NUEVA EVIDENCIA</p>
            <h2>Registrar pieza forense</h2>
            <p class="subtle-copy">
              Cada registro conserva caso, hash y ubicacion para sustentar trazabilidad.
            </p>
          </div>

          <form action="/evidence" method="POST" class="validated-form" novalidate>
            <label>
              Codigo del caso
              <input
                type="text"
                name="caseCode"
                placeholder="SOC-2026-001"
                maxlength="13"
                data-case-feedback-id="vault-case"
                required
              />
              <small class="field-hint is-neutral" data-case-feedback="vault-case">
                Usa el formato SOC-2026-001.
              </small>
            </label>

            <label>
              Nombre de la evidencia
              <input
                type="text"
                name="evidenceName"
                minlength="6"
                placeholder="Imagen forense de laptop gerencia"
                required
              />
            </label>

            <div class="form-grid">
              <label>
                Tipo de evidencia
                <select name="evidenceType" required>
                  <option value="">Selecciona</option>
                  <option value="Disk image">Disk image</option>
                  <option value="Memory dump">Memory dump</option>
                  <option value="Email archive">Email archive</option>
                  <option value="Log export">Log export</option>
                  <option value="Mobile extraction">Mobile extraction</option>
                </select>
              </label>

              <label>
                Nivel de custodia
                <select name="chainLevel" required>
                  <option value="">Selecciona</option>
                  <option value="Estandar">Estandar</option>
                  <option value="Restringida">Restringida</option>
                  <option value="Critica">Critica</option>
                </select>
              </label>
            </div>

            <label>
              Hash SHA-256
              <input
                type="text"
                name="sha256Hash"
                placeholder="64 caracteres hexadecimales"
                minlength="64"
                maxlength="64"
                data-hash-feedback-id="vault-hash"
                required
              />
              <ul class="validation-checklist" data-hash-checklist="vault-hash">
                <li class="is-pending" data-rule="hash-length">Debe tener 64 caracteres.</li>
                <li class="is-pending" data-rule="hash-hex">Solo acepta 0-9 y a-f.</li>
              </ul>
            </label>

            <div class="form-grid">
              <label>
                Ubicacion segura
                <input
                  type="text"
                  name="storageZone"
                  minlength="4"
                  placeholder="Locker A-12"
                  required
                />
              </label>

              <label>
                Estado de integridad
                <select name="integrityStatus" required>
                  <option value="">Selecciona</option>
                  <option value="Verificada">Verificada</option>
                  <option value="En analisis">En analisis</option>
                  <option value="Sellada">Sellada</option>
                  <option value="Requiere revision">Requiere revision</option>
                </select>
              </label>
            </div>

            <label>
              Notas de custodia
              <textarea
                name="notes"
                rows="5"
                minlength="24"
                placeholder="Describe procedencia, responsable inicial, sello, observaciones y cualquier detalle de la cadena."
                required
              ></textarea>
            </label>

            <button type="submit" class="primary-button" disabled>Guardar evidencia</button>
          </form>
        </article>

        <article class="glass-card vault-ledger-card">
          <div class="section-heading">
            <p class="eyebrow">LEDGER FORENSE</p>
            <h2>Custodias registradas</h2>
            <p class="subtle-copy">
              Cada entrada queda persistida con fecha, hash parcial visible y estado de integridad.
            </p>
          </div>
          {render_evidence_items(evidence_records)}
        </article>
      </section>
    </main>
    """
    return render_layout("Login SOC | Boveda Forense", body, "dashboard-body")


class LoginSocHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.session_id, self.session = self.get_session()

        if self.path == "/":
            if self.session.get("user_id"):
                self.redirect("/dashboard")
                return
            self.respond_html(render_index_page(self.pop_messages()))
            return

        if self.path == "/dashboard":
            user = self.require_user()
            if not user:
                return

            evidence_records = run_query(
                """
                SELECT evidence_records.*, users.full_name
                FROM evidence_records
                INNER JOIN users ON users.id = evidence_records.user_id
                WHERE evidence_records.user_id = ?
                ORDER BY evidence_records.created_at DESC
                """,
                (user["id"],),
                fetchall=True,
            )
            self.respond_html(render_dashboard(user, evidence_records, self.pop_messages()))
            return

        if self.path.startswith("/static/"):
            self.serve_static(self.path.replace("/static/", "", 1))
            return

        self.respond_not_found()

    def do_POST(self):
        self.session_id, self.session = self.get_session()

        if self.path == "/register":
            self.handle_register()
            return

        if self.path == "/login":
            self.handle_login()
            return

        if self.path == "/evidence":
            self.handle_evidence()
            return

        if self.path == "/logout":
            self.handle_logout()
            return

        self.respond_not_found()

    def parse_form(self):
        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length).decode("utf-8")
        parsed = parse_qs(raw_body, keep_blank_values=True)
        return {key: values[0].strip() for key, values in parsed.items()}

    def get_session(self):
        cookie_header = self.headers.get("Cookie", "")
        parsed = cookies.SimpleCookie()
        parsed.load(cookie_header)
        session_id = parsed.get(SESSION_COOKIE)

        if session_id and session_id.value in SESSIONS:
            return session_id.value, SESSIONS[session_id.value]

        new_session_id = secrets.token_hex(24)
        SESSIONS[new_session_id] = {}
        return new_session_id, SESSIONS[new_session_id]

    def pop_messages(self):
        return {
            "auth_error": self.session.pop("auth_error", ""),
            "auth_success": self.session.pop("auth_success", ""),
            "form_error": self.session.pop("form_error", ""),
        }

    def set_flash(self, key, message):
        self.session[key] = message

    def fetch_user(self, user_id):
        return run_query(
            "SELECT id, full_name, email, role FROM users WHERE id = ?",
            (user_id,),
            fetchone=True,
        )

    def require_user(self):
        user_id = self.session.get("user_id")
        if not user_id:
            self.set_flash("auth_error", "Debes iniciar sesion para acceder a la boveda.")
            self.redirect("/")
            return None

        user = self.fetch_user(user_id)
        if not user:
            self.session.pop("user_id", None)
            self.set_flash("auth_error", "Tu sesion ya no es valida.")
            self.redirect("/")
            return None
        return user

    def handle_register(self):
        form = self.parse_form()
        full_name = form.get("fullName", "")
        email = form.get("email", "").lower()
        password = form.get("password", "")
        confirm_password = form.get("confirmPassword", "")

        if not full_name or not email or not password or not confirm_password:
            self.set_flash("auth_error", "Completa todos los campos del registro.")
            self.redirect("/")
            return

        email_error = get_email_validation_error(email)
        if email_error:
            self.set_flash("auth_error", email_error)
            self.redirect("/")
            return

        if len(password) < 8:
            self.set_flash("auth_error", "La contrasena debe tener al menos 8 caracteres.")
            self.redirect("/")
            return

        if password != confirm_password:
            self.set_flash("auth_error", "Las contrasenas no coinciden.")
            self.redirect("/")
            return

        existing_user = run_query(
            "SELECT id FROM users WHERE email = ?",
            (email,),
            fetchone=True,
        )
        if existing_user:
            self.set_flash("auth_error", "Ese correo ya esta registrado.")
            self.redirect("/")
            return

        run_query(
            "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
            (full_name, email, hash_password(password)),
        )
        self.set_flash("auth_success", "Cuenta creada. Ahora puedes iniciar sesion.")
        self.redirect("/")

    def handle_login(self):
        form = self.parse_form()
        email = form.get("email", "").lower()
        password = form.get("password", "")

        if not email or not password:
            self.set_flash("auth_error", "Debes ingresar correo y contrasena.")
            self.redirect("/")
            return

        email_error = get_email_validation_error(email)
        if email_error:
            self.set_flash("auth_error", email_error)
            self.redirect("/")
            return

        user = run_query(
            "SELECT id, full_name, email, role, password_hash FROM users WHERE email = ?",
            (email,),
            fetchone=True,
        )

        if not user or not verify_password(password, user["password_hash"]):
            self.set_flash("auth_error", "Credenciales invalidas.")
            self.redirect("/")
            return

        self.session["user_id"] = user["id"]
        self.redirect("/dashboard")

    def handle_evidence(self):
        user = self.require_user()
        if not user:
            return

        form = self.parse_form()
        case_code = form.get("caseCode", "").upper()
        evidence_name = form.get("evidenceName", "")
        evidence_type = form.get("evidenceType", "")
        chain_level = form.get("chainLevel", "")
        sha256_hash = form.get("sha256Hash", "").lower()
        storage_zone = form.get("storageZone", "")
        integrity_status = form.get("integrityStatus", "")
        notes = form.get("notes", "")

        if not all(
            [
                case_code,
                evidence_name,
                evidence_type,
                chain_level,
                sha256_hash,
                storage_zone,
                integrity_status,
                notes,
            ]
        ):
            self.set_flash("form_error", "Todos los campos de la pieza forense son obligatorios.")
            self.redirect("/dashboard")
            return

        case_code_error = get_case_code_error(case_code)
        if case_code_error:
            self.set_flash("form_error", case_code_error)
            self.redirect("/dashboard")
            return

        sha256_error = get_sha256_error(sha256_hash)
        if sha256_error:
            self.set_flash("form_error", sha256_error)
            self.redirect("/dashboard")
            return

        if len(evidence_name) < 6:
            self.set_flash("form_error", "El nombre de la evidencia debe tener al menos 6 caracteres.")
            self.redirect("/dashboard")
            return

        if len(storage_zone) < 4:
            self.set_flash("form_error", "La ubicacion segura debe tener al menos 4 caracteres.")
            self.redirect("/dashboard")
            return

        if len(notes) < 24:
            self.set_flash("form_error", "Las notas de custodia deben tener al menos 24 caracteres.")
            self.redirect("/dashboard")
            return

        run_query(
            """
            INSERT INTO evidence_records (
              user_id,
              case_code,
              evidence_name,
              evidence_type,
              chain_level,
              sha256_hash,
              storage_zone,
              integrity_status,
              notes
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"],
                case_code,
                evidence_name,
                evidence_type,
                chain_level,
                sha256_hash,
                storage_zone,
                integrity_status,
                notes,
            ),
        )
        self.set_flash("auth_success", "Evidencia registrada correctamente en la boveda.")
        self.redirect("/dashboard")

    def handle_logout(self):
        self.session.pop("user_id", None)
        self.set_flash("auth_success", "Sesion cerrada.")
        self.redirect("/")

    def respond_html(self, content, status=200):
        encoded = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.set_session_cookie()
        self.end_headers()
        self.wfile.write(encoded)

    def serve_static(self, relative_path):
        target = (STATIC_DIR / relative_path).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.exists():
            self.respond_not_found()
            return

        content_type = "text/plain; charset=utf-8"
        if target.suffix == ".css":
            content_type = "text/css; charset=utf-8"
        elif target.suffix == ".js":
            content_type = "application/javascript; charset=utf-8"

        payload = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.set_session_cookie()
        self.end_headers()
        self.wfile.write(payload)

    def redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.set_session_cookie()
        self.end_headers()

    def respond_not_found(self):
        self.respond_html(
            render_layout(
                "404 | Login SOC",
                """
                <main class="dashboard-shell">
                  <section class="glass-card">
                    <p class="eyebrow">ROUTE NOT FOUND</p>
                    <h1>404</h1>
                    <p class="subtle-copy">La ruta solicitada no existe dentro de Login SOC.</p>
                  </section>
                </main>
                """,
                "dashboard-body",
            ),
            status=404,
        )

    def set_session_cookie(self):
        cookie = cookies.SimpleCookie()
        cookie[SESSION_COOKIE] = self.session_id
        cookie[SESSION_COOKIE]["path"] = "/"
        cookie[SESSION_COOKIE]["httponly"] = True
        self.send_header("Set-Cookie", cookie.output(header="").strip())

    def log_message(self, format_string, *args):
        return


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), LoginSocHandler)
    print(f"Login SOC activo en http://127.0.0.1:{PORT}")
    server.serve_forever()
