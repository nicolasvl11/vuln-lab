# BugVault

[![CI](https://github.com/nicolasvl11/vuln-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasvl11/vuln-lab/actions/workflows/ci.yml)

> **WARNING: deliberately insecure application.**
> BugVault is vulnerable on purpose, for AppSec education and tool testing.
> Never deploy it to a public network or a production environment.
> `docker-compose.yml` binds its ports to `127.0.0.1` only. Keep it that way.

BugVault is a small note-sharing app built with Spring Boot 3.5, Java 21 and PostgreSQL. It contains 8 vulnerabilities from the OWASP Top 10 (2021). Each one has a vulnerable code path and a secure one, selected by configuration, so you can send the same request to both and compare the results.

## Vulnerabilities

| # | Vulnerability | CWE | OWASP 2021 | Endpoint | Covered by |
|---|---|---|---|---|---|
| V1 | SQL injection | CWE-89 | A03 | `GET /notes/search?q=` | `SqliVulnTest` |
| V2 | OS command injection | CWE-78 | A03 | `GET /api/notes/{id}/export?filename=` | `ExportServiceTest`, `ExportControllerTest` |
| V3 | Path traversal | CWE-22 | A01 | `GET /api/files/download?name=` | `PathTraversalVulnTest` |
| V4 | Broken object-level authorization (IDOR) | CWE-639 | A01 | `GET /notes/{id}` | `IdorVulnTest` |
| V5 | Cross-site scripting, reflected and stored | CWE-79 | A03 | `GET /notes/search?q=` (reflected), `POST /notes` then `GET /notes/{id}` (stored) | `XssVulnTest`, `NoteCreateStoredXssTest` |
| V6 | Insecure deserialization | CWE-502 | A08 | `POST /api/import` | `ImportServiceTest`, `ImportControllerTest` |
| V7 | Security misconfiguration: exposed actuator, no security headers | CWE-200 | A05 | `GET /actuator/env` and the rest of `/actuator/*` | `MisconfigVulnTest`, `ActuatorHardeningTest` |
| V8 | Broken JWT authentication (`alg:none` accepted) | CWE-287 | A07 | `GET /api/auth/me` | `JwtServiceTest`, `AuthControllerTest` |

`GET /notes/{id}`, `GET /notes/new` and `POST /notes` require HTTP Basic login. The other endpoints are open.

## Quick start

You need Docker with Compose. The commands in this README use Bash syntax.

```bash
git clone https://github.com/nicolasvl11/vuln-lab
cd vuln-lab
docker compose up --build -d
```

- App: <http://localhost:8080/notes>
- API docs: <http://localhost:8080/swagger-ui.html>

To stop the app and delete its data, run `docker compose down -v`.

## Switching between vulnerable and secure

The app starts in `vulnerable` mode. Set `VULN_MODE` and run `up` again to recreate the app container:

```bash
VULN_MODE=secure docker compose up -d app       # every vulnerability off
VULN_MODE=vulnerable docker compose up -d app   # back to the default
```

In `vulnerable` mode you can also turn off a single vulnerability:

```bash
VULN_SQLI=false docker compose up -d app
```

| Variable | Controls |
|---|---|
| `VULN_SQLI` | V1 |
| `VULN_COMMAND_INJECTION` | V2 |
| `VULN_PATH_TRAVERSAL` | V3 |
| `VULN_IDOR` | V4 |
| `VULN_XSS` | V5 |
| `VULN_DESERIALIZATION` | V6 |
| `VULN_MISCONFIG` | V7 |
| `VULN_JWT_NONE` | V8 |

All of them default to `true`. `VULN_MODE=secure` overrides them. To see what is active:

```bash
curl http://localhost:8080/api/_vuln/flags
```

## Example: forging an admin token (V8)

This is one example. The [exploit guide](docs/exploits.md) has a request for each of the 8 vulnerabilities.

This token has no signature. Its header is `{"alg":"none"}` and its payload is `{"sub":"attacker","role":"ADMIN"}`. The user `attacker` does not exist in the database.

```bash
TOKEN=eyJhbGciOiJub25lIn0.eyJzdWIiOiJhdHRhY2tlciIsInJvbGUiOiJBRE1JTiJ9.
curl -w '\nHTTP %{http_code}\n' -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/auth/me
```

In `vulnerable` mode, the server trusts the token:

```
{"username":"attacker","role":"ADMIN"}
HTTP 200
```

In `secure` mode, the same request is rejected because only tokens signed with the server's key are accepted:

```
Invalid token
HTTP 401
```

## Architecture

```mermaid
flowchart LR
    client["Browser, curl or scanner"] --> security["Spring Security"]
    security --> controllers["Controllers: notes, export, files, importer, auth"]
    controllers --> services["Services"]
    flags["VulnFlags (VULN_* variables)"] -.->|"pick the code path"| security
    flags -.-> controllers
    flags -.-> services
    services --> db[("PostgreSQL")]
    controllers -->|"audit events"| db
```

The code is under `src/main/java/com/bugvault`, with one package per area. Flyway creates the schema and `DataSeeder` adds the test users and notes at startup.

## Tests

You need Java 21. The tests use an in-memory H2 database, so PostgreSQL is not required.

```bash
./mvnw test
```

There are 67 tests. On Linux, 66 run and 1 is skipped: it checks a path traversal payload with backslashes, which are path separators only on Windows.

## Scanner

[sast-scanner-py](https://github.com/nicolasvl11/sast-scanner-py) can scan both the source code and the running app. Its DAST mode has 8 probes, one for each vulnerability above. It needs Python 3.10 or later and no extra packages to run a scan.

Clone it next to this repository:

```bash
# from the folder that contains vuln-lab
git clone https://github.com/nicolasvl11/sast-scanner-py
cd sast-scanner-py

# Source code only
python cli.py scan ../vuln-lab/src/main --format html

# Running app only
DAST_PASSWORD=alice123 python cli.py dast http://localhost:8080 --format html

# Both in one report
DAST_PASSWORD=alice123 python cli.py unified --sast-path ../vuln-lab/src/main --dast-url http://localhost:8080 --format html
```

The IDOR probe logs in as `alice` and reads the password from `DAST_PASSWORD`. Without it, that probe is skipped. The scanner exits with code 1 when it finds critical or high issues, so that is the expected result in `vulnerable` mode.

## What the CI checks

The [CI workflow](.github/workflows/ci.yml) runs on every push to `main`, on pull requests and on demand. It has two jobs:

- **`test`** runs the test suite on Java 21.
- **`dast`** starts the app with Docker Compose, once in each mode, and runs a pinned version of the scanner against it. In `vulnerable` mode all 8 probes must report a finding. In `secure` mode none may. A probe that is skipped or fails to run also fails the job.

The `dast` job uploads the scanner report as an artifact.

## Known limitations

- The app container runs as root and has no healthcheck. Only the database container has one.
- There is no file upload endpoint. V3 is shown by reading files that already exist in the container.
- There is no global error handling. Unexpected errors return Spring Boot's default error response.
- The JWT signing secret is in `application.yml` in both modes. Secure mode stops `/actuator/env` from exposing it, but does not remove it from the source.
- The JWT is only used by `GET /api/auth/me`. The forged admin role does not unlock any other endpoint.

## Test users

`DataSeeder` creates these users at startup. Their passwords are public, so use them only here.

| User | Password | Role |
|---|---|---|
| `alice` | `alice123` | USER |
| `bob` | `bob123` | USER |
| `admin` | `admin123` | ADMIN |

`alice` and `bob` each own a private note. In `vulnerable` mode, `alice` can read the one that belongs to `bob` (V4).

## Responsible use

Use this project to learn about application security, to test SAST and DAST tools, or for security training. Do not use what you practice here against systems you do not own or have permission to test.
