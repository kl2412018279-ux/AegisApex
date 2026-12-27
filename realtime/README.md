# AegisApex Realtime

A small **Express + Socket.IO** server that pushes live device and agent-job updates to signed-in dashboard users.

- **Signed-in users only.** A browser connects with its Supabase access token. The server checks the token with Supabase, then joins the socket to one room per organization the user belongs to.
- **Each organization sees only its own updates.** Events go to the `org:<id>` room of the device's organization.
- **An allowlist of fields.** Only safe columns (hostname, status, risk level, timestamps…) are ever sent; SSH credentials, host keys and configurations are never broadcast.
- **Optional.** When the dashboard has `NEXT_PUBLIC_REALTIME_URL` set it uses this server; otherwise it keeps using Supabase Realtime directly.

## How it works

```mermaid
flowchart LR
    db[("Supabase PostgreSQL<br/>devices, agent_jobs")] -->|"change feed<br/>(service role)"| rt["realtime/<br/>Express + Socket.IO"]
    rt -->|"device:update, job:update<br/>to org:&lt;id&gt; room"| dash["Dashboard<br/>(socket.io-client)"]
    dash -->|"connect with<br/>Supabase access token"| rt
```

| Event | Sent when | Payload |
|---|---|---|
| `ready` | right after connecting | `{ organizations }` |
| `device:update` | a device row changes | `id, hostname, connection_status, risk_level, os_version, last_seen_at, last_collection_error, next_collection_at, updated_at` |
| `job:update` | an agent job changes | `id, device_id, kind, status, error (≤300 chars), created_at, started_at, finished_at` |

`GET /health` returns `{ status, clients }` without authentication.

## Run it

```bash
cd realtime
cp .env.example .env    # SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, ALLOWED_ORIGINS
npm install
npm run build
node --env-file=.env dist/main.js
```

Or with Docker: `docker build -t aegisapex-realtime . && docker run --env-file .env -p 3002:3002 aegisapex-realtime`.

Then set `NEXT_PUBLIC_REALTIME_URL` (for example `https://realtime.example.com`) in the dashboard's environment and redeploy it. Vercel can't host a long-lived WebSocket server, so run this service on a host that can, such as Render, Railway, Fly.io or a small VM.

## Code map

| File | What it does |
|---|---|
| `src/server.ts` | Express app, Socket.IO server, token check, org rooms, `publishDevice` / `publishJob` |
| `src/auth.ts` | Checks a Supabase access token and loads the user's organizations |
| `src/events.ts` | Turns database rows into events through a field allowlist |
| `src/source.ts` | Subscribes to Supabase's change feed and forwards changes |
| `src/config.ts` | Reads and checks the environment at start-up |

## Tests

`npm test` compiles and runs the tests with Node's built-in test runner. They start the real server and connect real Socket.IO clients to check that unauthenticated connections are refused, that one organization never receives another's updates, and that secret fields are never sent.
