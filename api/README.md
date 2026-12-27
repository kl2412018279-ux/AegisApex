# AegisApex API

A small read-only REST API over the AegisApex database, built with **NestJS** and **Prisma**. Other tools (a SIEM, a ticketing system, a Power BI report) can read devices, scans and alerts without going through the dashboard.

- **Read-only.** It never writes: changes still go through the dashboard and its approval workflow.
- **One organization per key.** Every query is scoped to `AEGIS_API_ORG_ID`. Another organization's device returns 404.
- **No secrets.** The Prisma schema maps only safe columns. SSH credentials, host keys and raw configurations can't be selected at all.
- **The schema belongs to Supabase.** Tables are created by `supabase/migrations`. Prisma only reads them: run `prisma generate`, never `prisma migrate` or `db push`.

## Endpoints

All `/v1` routes need the key as `x-api-key: <key>` or `Authorization: Bearer <key>`.

| Method | Path | Returns |
|---|---|---|
| GET | `/health` | `{ status, database }` (public, no data) |
| GET | `/v1/devices?risk=HIGH&limit=100` | Devices, optionally filtered by risk (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`); `limit` 1–500 |
| GET | `/v1/devices/summary` | Device count per risk level, plus the total |
| GET | `/v1/devices/:id` | One device with its latest scan |
| GET | `/v1/devices/:id/scans?limit=20` | Scan history, newest first; `limit` 1–100 |
| GET | `/v1/alerts?status=pending&limit=50` | Alerts with the device hostname; `status` is `pending`, `sent`, `failed` or `suppressed` |

```bash
curl -H "x-api-key: $AEGIS_API_KEY" http://localhost:3001/v1/devices/summary
# {"total":7,"byRisk":{"CRITICAL":1,"HIGH":5,"MEDIUM":0,"LOW":1,"UNASSESSED":0}}
```

## Run it

```bash
cd api
cp .env.example .env      # fill in DATABASE_URL, AEGIS_API_KEY, AEGIS_API_ORG_ID
npm install               # also runs prisma generate
npm run build
node --env-file=.env dist/main.js
```

Or with Docker: `docker build -t aegisapex-api . && docker run --env-file .env -p 3001:3001 aegisapex-api`.

The API refuses to start if the key is shorter than 24 characters, the organization id isn't a UUID, or `DATABASE_URL` is missing.

## Code map

| File | What it does |
|---|---|
| `prisma/schema.prisma` | Maps `devices`, `scans` and `alert_events` (safe columns only) |
| `src/config.ts` | Reads and checks the environment at start-up |
| `src/auth/api-key.guard.ts` | Checks the key with a constant-time comparison |
| `src/devices/devices.service.ts` | Device queries, all scoped to the organization |
| `src/alerts/alerts.service.ts` | Alert queries |
| `src/health.controller.ts` | Health check that pings the database |
| `src/main.ts` | Starts the app with the `/v1` prefix |

## Tests

```bash
npm test                                   # unit tests, no database needed
PGHOST=localhost PGUSER=postgres test/setup-db.sh
DATABASE_URL=postgresql://postgres@localhost:5432/aegis_api_e2e npm run test:e2e
```

The e2e tests build a real PostgreSQL database from the Supabase migrations, seed two organizations, and check scoping, validation, the API key, and that no credentials appear in any response. CI runs both.
