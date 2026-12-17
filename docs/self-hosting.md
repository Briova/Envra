# Envra Self-Hosting Guide

A self-hosted Relay hosts one team. Clients encrypt ordinary chat messages and attachments before sending them. The Relay stores account and delivery metadata. Administrators can read excerpts that members explicitly share in reports, as well as submitted feedback.

In self-hosted mode, public registration is disabled from startup. Create accounts in the admin console. Keep the initial setup token private and enter it on the HTTPS admin page.

All three self-hosted deployment methods automatically expose the minimalist **Self-Hosted Admin Console** at `/admin` when `ENVRA_MODE=self_hosted` (default).

Upgrade the apps with the Relay. A voluntary leave or legacy removal blocks sends until a remaining device with the updated app and group keys synchronizes. Old clients receive HTTP 409 on group replacement. The upgrade does not reconstruct historical departures.

---

## Option 1: Docker (Single Container)

```bash
# Build locally from repo root (or pull your published image)
docker build -f deploy/Dockerfile -t envra-server:latest .

# Run in one command
docker run -d \
  --name envra \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v envra-data:/var/lib/envra \
  -e ENVRA_PUBLIC_URL=https://chat.yourcompany.com \
  envra-server:latest

# Read the one-time administrator setup token
docker logs envra
```

Terminate TLS at a reverse proxy serving the configured public URL. Open `/admin` and paste the one-time token from the server logs to create the first administrator. Protect these logs and avoid putting the token in URLs. The transaction that creates the administrator consumes the token.

For headless Docker setup, inject `ENVRA_ADMIN_USERNAME` and `ENVRA_ADMIN_PASSWORD` using your secret manager. These credentials follow the same validation as interactive setup. Remove the initial credentials from the service environment afterwards.

Or with Docker Compose (custom port + optional automatic HTTPS domain binding):

```bash
# Default port 8080 (or override host port with ENVRA_PORT=9090):
ENVRA_PORT=8080 docker compose -f deploy/docker-compose.yml up -d

# With custom domain + automatic Let's Encrypt HTTPS (built-in Caddy reverse proxy):
ENVRA_DOMAIN=chat.yourcompany.com ENVRA_PUBLIC_URL=https://chat.yourcompany.com \
  docker compose -f deploy/docker-compose.yml --profile tls up -d

docker compose -f deploy/docker-compose.yml logs -f
```

Compose publishes HTTP on `127.0.0.1:8080` by default. A local reverse proxy can use that address or an alternate host port selected with `ENVRA_PORT=9090`. For an existing proxy on a separate host, set `ENVRA_HOST_IP` to the Relay's private interface address and restrict the published port to the proxy. For example, prefix the Compose command with `ENVRA_HOST_IP=10.0.0.8 ENVRA_PORT=9090` using your own address. The bundled Caddy reaches the container directly on port 8080. See [the Nginx example](../deploy/nginx.conf.example) for WebSocket upgrade headers and request limits.

On a PaaS, `envra-server` automatically binds `0.0.0.0:$PORT` (or `ENVRA_PORT` / `ENVRA_BIND`) and exposes `/health` & `/healthz`.

---

## Option 2 — Linux VPS with systemd

Use a trusted, reviewed source checkout. Build the binary as a regular user from the repository root. Review the installer before running it with administrative privileges.

```bash
cargo build --release --locked -p envra-server

# Choose one installation mode.
sudo bash scripts/install.sh --binary ./target/release/envra-server --domain chat.yourcompany.com

# Or use an existing reverse proxy on this host.
sudo bash scripts/install.sh --binary ./target/release/envra-server --port 9090 --no-caddy
```

The installer sets up `envra-server.service` under a dedicated user. It places the executable under `/var/lib/envra/bin`, writes initial settings to `/etc/envra/envra.env`, and binds the Relay to loopback. With `--domain` it configures Caddy on a fresh host. If a Caddyfile already exists, add the reverse proxy to your configuration. Verify HTTPS on the public URL. Read the one-time token privately with `sudo journalctl -u envra-server -n 50 --no-pager` and enter it on `/admin` to finish setup. Keep the same data directory and port when repeating the installer. Existing environment settings are preserved.

To install a prebuilt binary, pass `--binary-url` with an HTTPS URL and `--sha256` with the expected 64-digit digest obtained independently from a trusted release channel. A missing or mismatched digest stops installation. A checksum obtained from the same untrusted download location cannot establish authenticity. The installer has no automatic download fallback.

### Binary updates

Manual installation from a reviewed checkout works without release keys. In-place updates are disabled unless the server has a trusted Ed25519 verification key and the release specifies both a SHA-256 digest and an Ed25519 signature for the host architecture. The source tree ships with a placeholder key. To enable binary updates, set `ENVRA_SERVER_UPDATE_PUBKEY_B64` to the independently verified base64-encoded 32-byte public key and optionally set `ENVRA_SERVER_UPDATE_URL` to your HTTPS release manifest in `/etc/envra/envra.env`. Restart the service. Keep signing keys off the Relay host.

The updater verifies the downloaded binary before replacement. It rejects older or equal versions and files over 200 MiB. Docker deployments should rebuild the image from a reviewed checkout. An optional `ENVRA_DEPLOY_HOOK_URL` triggers an external deployment pipeline, which must enforce its own signature checks.

### Data and backups

Back up SQLite and the entire `blobs/` subdirectory together. Stop the service or use consistent storage snapshots and test restoration before upgrades. A bare binary uses `./data` by default. Docker and the installer set `ENVRA_DATA_DIR=/var/lib/envra`. The default per-file encrypted payload limit is 25 MiB, configurable up to 128 MiB. Lower proxy limits and JSON base64 overhead can further reduce usable file size.

**Upgrading an older bare binary** — if you previously ran without `ENVRA_DATA_DIR`, raw attachments may be under the service account's temporary directory in `envra-server-blobs/blobs/`. Stop the old service and back up that directory before the OS can clear it. Copy this instance's matching `<blob_id>.enc` files into `./data/blobs/`, preserving ownership and permissions. Match IDs against the `blobs` table where `ciphertext_b64 = '__disk__'`. Keep the originals until you have verified downloads on the upgraded server.

### Rehearse the upgrade and rollback

1. Record the deployed binary or image digest and keep a usable copy. Stop all writers with `sudo systemctl stop envra-server` or `docker compose -f deploy/docker-compose.yml stop envra-server`. Snapshot the entire data directory or persistent volume, including `envra_server.db`, SQLite sidecar files and `blobs/`. Save service settings, proxy configuration and secrets separately in protected storage. Never run `docker compose down -v` as part of an upgrade.
2. Restore a copy to an isolated directory or new volume with the original permissions. Run `sqlite3 /path/to/copy/envra_server.db 'PRAGMA integrity_check;'` on the existing copied database and require `ok`. Start the candidate on an isolated port against this copy. Startup applies SQLite schema changes. Check `/health`, administrator login, delivery between two test accounts and a download of an existing attachment.
3. Upgrade the stopped deployment with the same data path or volume. Keep public traffic paused until the checks pass. For Compose, retain the project name and rebuild with `docker compose -f deploy/docker-compose.yml up -d --build envra-server`.
4. If recovery is needed, stop the new service and preserve its current state. Restore the matching pre-upgrade data snapshot to a clean location and restore the old executable or image plus settings. Repeat the checks before routing traffic. Restoring an old snapshot loses later writes, so reconcile any new data before switching. Restoring only the old executable may leave it reading an incompatible schema.

---

## Option 3 — Cloudflare Workers and D1

Use Node.js 22.13 or newer for the local SQLite tests. Run the following from the repository root.

```bash
cd deploy/cloudflare
npm ci
npm run typecheck
npm test
npx wrangler login
npx wrangler d1 create envra-db --config wrangler.selfhosted.toml
# Set database_id in wrangler.selfhosted.toml to the returned ID.
# Optional: create a private R2 bucket and enable its BLOBS_R2 binding.
npx wrangler d1 migrations apply envra-db --remote --config wrangler.selfhosted.toml
npx wrangler deploy --config wrangler.selfhosted.toml
npx wrangler secret put ENVRA_BOOTSTRAP_TOKEN --config wrangler.selfhosted.toml
```

Generate a high-entropy random token in a password manager and enter it at the [Worker secret prompt](https://developers.cloudflare.com/workers/configuration/secrets/). Until it is configured, the first administrator cannot be created. Use the same token directly in the HTTPS `/admin` form and remove the secret after setup. Existing administrators continue to sign in without it.

The self-hosted template runs hourly cleanup. The optional Worker setting `message_retention_days` defaults to 0, preserving all messages. Authenticated administrators can set 1–3650 days through `PATCH /v1/admin/settings`. Cleanup then permanently removes expired application ciphertext, preserving the MLS commit chain. Attachment retention is managed separately. The health endpoint also triggers rate-limited cleanup when Cron is unavailable.

See the [Cloudflare deployment guide](CLOUDFLARE_DEPLOY.md) for Dashboard installation and troubleshooting.

### Worker backups and rollback

Pause writes and scheduled cleanup before taking a consistent snapshot. Save the current code, bindings, Durable Object migration history and secrets securely. From `deploy/cloudflare`, use [D1 export and import](https://developers.cloudflare.com/d1/best-practices/import-export-data/). Set `BACKUP_DIR` to a protected directory outside the checkout. For a recovery drill, set `RECOVERY_CONFIG` to a separate Wrangler configuration for an empty D1 database named `envra-recovery`. Separately back up all objects in the private R2 bucket, preserving keys and metadata.

```sh
umask 077
npx wrangler d1 export envra-db --remote --config wrangler.selfhosted.toml --output "$BACKUP_DIR/relay.sql"
# Recovery drill only. Use a separate config pointing to an empty recovery database.
npx wrangler d1 execute envra-recovery --remote --config "$RECOVERY_CONFIG" --file "$BACKUP_DIR/relay.sql"
```

Restore R2 into a separate private bucket and test the recovered database and bucket together on an isolated Worker. Check `/health`, sign-in, message delivery and a prior attachment. For upgrades, retain the production bindings and apply only pending migrations before deploying. A [Worker rollback](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/) does not rewind D1 or R2. Use a compatible previous version only when bindings and migrations permit it. Otherwise preserve the failed state, verify the recovered copy with the matching code and account for writes since backup before switching traffic.
