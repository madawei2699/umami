# Self-host Umami on Fly.io with an existing PostgreSQL database

This optional configuration packages the exact application source into the
standalone Next.js Docker runtime. It does not change Vercel deployment or
the application schema. The example assumes an existing, already migrated
PostgreSQL database; do not use it to provision a new database or migrate
another version automatically.

## Setup

1. Create an app in your Fly organization. Copy `fly.toml.example` to a
   local, ignored `fly.toml`. Replace the app name and primary region with
   your own. Place the app in the database's region and private network.
2. Preserve your existing environment variables using encrypted Fly secrets.
   Never put credentials into Docker build args or this repository. If the
   previous Umami installation had no APP_SECRET, this version derives its
   secret from DATABASE_URL. For a connection URL change, preserve the
   *exact previous DATABASE_URL string* as APP_SECRET, via encrypted
   secrets only, so that the effective hash and established sessions are
   retained. Do not hash the previous URL before setting APP_SECRET.
3. Use the database's documented private connection transport. Some Fly
   Postgres Flycast endpoints are encrypted at the private WireGuard
   network layer but do not accept application-level PostgreSQL TLS.
   Only for that verified private route, use its required SSL mode
   (typically `sslmode=disable`); never disable TLS on a public
   database endpoint.
4. Build/deploy one Machine:

   ```sh
   fly deploy --remote-only --ha=false
   ```

   The image build uses the pinned dependency lock and the PostgreSQL
   schema generator, without needing the production connection URL.
   The startup sequence checks the existing database connection and version,
   updates tracker routing, and runs the standalone Node server directly.
   The example sets SKIP_DB_MIGRATION=1 intentionally; migrations must be
   evaluated separately as an explicit operation.

## Memory and validation

The example's 256 MiB is a cautious starting point for small traffic, not a
guarantee for all datasets. Verify cold startup, tracker JavaScript, the
`/api/send` CORS preflight, authenticated history and API bursts at 256 MiB.
Use `fly scale memory 512` if startup/restarts, response errors or low
memory headroom occur. Update the local configuration when changing tier.

Keep one Machine running (`auto_stop_machines = "off"`) to avoid cold-start
loss for continuously received analytics. Before hostname changes, verify
the new Fly hostname and certificate, preserve the existing DNS record for
rollback, and validate normal tracker traffic naturally arriving in the
existing database. Do not submit fabricated production analytics solely
for testing. The existing deployment and database should remain intact.

The example uses the default shared IPv4 ingress and IPv6, no attached
volume or dedicated IPv4. Compute and transfer costs vary by region; check
the current Fly pricing for your configuration.
