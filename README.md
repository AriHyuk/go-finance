# go-finance

Personal finance REST API built with Go, Gin, and PostgreSQL (`pgx/v5`) following Clean / Hexagonal Architecture.

## Features

- **JWT Authentication:** Registration, login, `bcrypt` hashing (cost 12), anti-enumeration login errors, per-IP token-bucket rate limiting on `/api/auth/*`, and configurable `TRUSTED_PROXIES`.
- **Wallets:** User-scoped wallets (`cash`, `bank`, `ewallet`, `other`) with `BIGINT` (`int64`) balances, currency code (`IDR` default), unique case-insensitive naming, and metadata-only updates (balances mutate only through transactions).
- **Categories:** User-scoped `income` and `expense` categories with type-scoped uniqueness and `?type=` filtering.
- **Transactions (Atomic Ledger):** `income`, `expense`, and inter-wallet `transfer` executed inside `pgx.Tx` with deterministic `ORDER BY id ASC FOR UPDATE` wallet row locking to prevent deadlocks and negative balances (`ON DELETE RESTRICT` on referenced wallets/categories).
- **Financial Reports:** Multi-currency wallet balance summaries, cashflow summaries (`transfer` excluded from income/expense totals), category breakdowns, and monthly UTC trends.
- **Operational Readiness:** Structured `log/slog` logging, sanitized HTTP error responses, `/health` & `/ready` probes, HTTP server timeouts, graceful shutdown (`SIGINT`/`SIGTERM`), and non-root multi-stage Docker build.

## Project Structure

```text
go-finance/
├── .github/workflows/ci.yml
├── cmd/api/main.go                     # Entrypoint, wiring, HTTP server & graceful shutdown
├── internal/
│   ├── config/                         # Viper env loader (DB_* / POSTGRES_* fallback)
│   ├── core/
│   │   ├── domain/                     # Entities, DTOs, domain errors
│   │   ├── port/                       # Repository & service interfaces
│   │   └── service/                    # Business logic & unit tests
│   ├── adapter/
│   │   ├── handler/rest/               # Gin handlers, router, probe & handler tests
│   │   └── repository/postgres/        # pgxpool SQL repositories
│   └── middleware/                     # JWT guard & per-IP rate limiter
├── migrations/                         # SQL migrations (001–004)
├── pkg/
│   ├── database/                       # pgxpool setup & retry loop
│   └── logger/                         # slog factory (JSON in production, text in dev)
├── postman/                            # Postman Collection v2.1 & environment presets
├── docker-compose.yml
├── dockerfile
└── Makefile
```

## Quick Start

### 1. Environment Configuration

Copy `.env.example` to `.env` and fill in strong values:

```bash
cp .env.example .env
```

Key variables (see [`.env.example`](.env.example)):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `APP_ENV` | `development` | `development` or `production` (switches Gin release mode & JSON `slog`) |
| `APP_PORT` | `:8080` | Listen address (`8080` is normalized to `:8080`) |
| `DB_HOST` / `DB_PORT` | `localhost` / `5432` | PostgreSQL host and port (`db_finance` inside Docker Compose) |
| `POSTGRES_USER` / `DB_USER` | *(required)* | PostgreSQL user (`DB_*` overrides `POSTGRES_*`) |
| `POSTGRES_PASSWORD` / `DB_PASSWORD` | — | PostgreSQL password |
| `POSTGRES_DB` / `DB_NAME` | *(required)* | PostgreSQL database name |
| `DB_SSLMODE` | `disable` (Compose) | Optional PostgreSQL `sslmode` |
| `JWT_SECRET` | *(required)* | HMAC-SHA256 signing secret (recommend `>= 32` bytes) |
| `JWT_EXPIRY_MINUTES` | `15` | Access token TTL in minutes |
| `TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy CIDRs/IPs; empty disables proxy header trust |
| `AUTH_RATE_LIMIT_RPM` | `10` | Per-IP requests/min allowed on `/api/auth/*` |
| `AUTH_RATE_LIMIT_BURST` | `5` | Burst capacity per IP on `/api/auth/*` |

### 2. Run with Docker Compose

```bash
make docker-up
```

Apply SQL migrations (`001` through `004` in `migrations/`) against PostgreSQL, or via `migrate`:

```bash
DATABASE_URL="postgres://<user>:<pass>@localhost:5432/<db>?sslmode=disable" make migrate-up
```

The API listens on `127.0.0.1:8081` (`go_backend_app`) and PostgreSQL on `127.0.0.1:5432` (`pg_db_finance`).

### 3. Run Locally with Go

```bash
make run
```

## API Endpoints

### Health Probes (Public)
- `GET /health` — Liveness probe (`200 OK`)
- `GET /ready` — Readiness probe checking PostgreSQL connectivity (`200 OK` / `503`)
- `GET /api/health` — Readiness alias (`200 OK` / `503`)

### Authentication (Public, Rate-Limited)
- `POST /api/auth/register` — Register user (`201 Created`, `409` duplicate email)
- `POST /api/auth/login` — Authenticate and issue JWT access token (`200 OK`, `401` invalid credentials)

### Protected Routes (`Authorization: Bearer <token>`)
- `GET /api/protected` — Auth demo endpoint returning authenticated `user_id`
- `POST /api/wallets` — Create wallet (`cash`, `bank`, `ewallet`, `other`)
- `GET /api/wallets` — List user wallets
- `GET /api/wallets/:id` — Get wallet by ID
- `PATCH /api/wallets/:id` — Update wallet metadata (`name`, `type`)
- `DELETE /api/wallets/:id` — Delete unused wallet (`409` if referenced by transactions)
- `POST /api/categories` — Create category (`income`, `expense`)
- `GET /api/categories?type=` — List user categories (optional `income`/`expense` filter)
- `GET /api/categories/:id` — Get category by ID
- `PATCH /api/categories/:id` — Update category metadata
- `DELETE /api/categories/:id` — Delete unused category (`409` if referenced by transactions)
- `POST /api/transactions` — Record `income`, `expense`, or `transfer` (`422` insufficient balance)
- `GET /api/transactions` — List with `?wallet_id=`, `?category_id=`, `?type=`, `?start_date=`, `?end_date=`, `?page=`, `?limit=` (max `100`)
- `GET /api/transactions/:id` — Get transaction by ID
- `PATCH /api/transactions/:id` — Update transaction metadata (`description`, `occurred_at`)
- `DELETE /api/transactions/:id` — Delete transaction and atomically revert wallet balances
- `GET /api/reports/summary` — Balances & cashflow grouped by currency + category breakdown (`?start_date=`, `?end_date=`, `?currency=`)
- `GET /api/reports/monthly` — Monthly cashflow trend (`?year=`, `?currency=`)

## Testing & Postman

```bash
go vet ./...
go test -v -count=1 -cover ./...
go build ./...
```

Import the Postman Collection v2.1 and environment presets from `postman/`:
- `postman/go-finance.postman_collection.json`
- `postman/go-finance-staging-tunnel.postman_environment.json` (`http://localhost:8081`)
- `postman/go-finance-local.postman_environment.json` (`http://localhost:8080`)

See [TESTING.md](TESTING.md) for testing conventions.
