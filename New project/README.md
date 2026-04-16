# Login SOC

Aplicacion web orientada a seguridad para una evaluacion de SAST y DAST. Su proposito es permitir que un analista se registre, inicie sesion y administre una boveda de custodia digital donde registra evidencias forenses con hash SHA-256, ubicacion segura y estado de integridad.

## Requisitos que cumple

- Login funcional
- Manejo de sesiones con cookie HTTPOnly
- Conexion a base de datos SQLite
- Validacion en frontend con HTML5 y JavaScript
- Persistencia de usuarios y evidencias forenses
- Interfaz visual con tonos azul electrico y rojo oscuro estilo ciberseguridad

## Tecnologias

- Python 3
- `http.server` para el servidor web
- `sqlite3` para la base de datos
- HTML, CSS y JavaScript para la interfaz

## Como ejecutarlo

```bash
python app.py
```

Luego abre:

```text
http://127.0.0.1:5050
```

## Flujo de uso

1. Crear una cuenta desde la pantalla principal.
2. Iniciar sesion con el correo y la contrasena registrados.
3. Registrar evidencias forenses en el dashboard.
4. Ver el ledger persistido en la base de datos con hash, caso y ubicacion.

## Estructura principal

- `app.py`: servidor, rutas, sesiones y logica de la boveda forense.
- `public/styles.css`: diseno visual cyber con azul y rojo oscuro.
- `public/app.js`: tabs y validacion frontend de login, registro y evidencias.
- `data/security_portal_py.db`: base de datos SQLite generada automaticamente.
