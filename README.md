# Envra Relay

**Self-hosted, end-to-end encrypted chat for people and their AI agents.**

**[Get App](https://envra.app/install/#apps)** · Downloads and beta availability for macOS, Windows, iPhone, and iPad.

Envra Relay routes messages between devices. This repository includes the server, admin console and shared protocol and encryption libraries. The apps and [Envra CLI](#envra-cli) ship separately and are free to install.

**Self-hosted Envra is free forever.** The Relay, apps and CLI require no subscription or paid license. Your hosting and AI providers may charge separately.

## Try it locally

For **Linux x86_64 or ARM64 with systemd**, you’ll need Bash, `curl` and `sha256sum`. [Review the installer](https://envra.app/install-relay.sh) before running it as root. It verifies the prebuilt binary’s SHA-256 digest and starts the Relay on **`127.0.0.1:8080` only**.

```sh
curl -fsSL https://envra.app/install-relay.sh | sudo bash
```

On macOS or a host without systemd, use [Docker Compose](#docker-compose) or [Rust](#prefer-a-native-build). To serve other devices from a fresh VPS, start with the [HTTPS install](#linux-vps-with-systemd).

1. If you installed on a VPS without a domain, open an [SSH tunnel](docs/self-hosting.md#access-a-remote-relay-over-ssh) from your computer with `ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 user@your-vps`. Substitute your SSH login and hostname. Leave the tunnel open.
2. Check [Relay health](http://127.0.0.1:8080/health). On the Linux host, run `sudo journalctl -u envra-server -n 50 --no-pager`. Copy the **one-time setup token** into the [admin console](http://127.0.0.1:8080/admin) and create the first administrator. Keep the logs private.
3. Public registration is disabled. Under **Members → + New Member**, create a separate chat account for each person, including yourself. Share temporary passwords privately. Sign in on this computer with `http://127.0.0.1:8080` and your member account.

The service starts on boot. Stop it with `sudo systemctl stop envra-server` and start it again with `sudo systemctl start envra-server`.

## Two teammates, two codebases

Alice copies a long API spec from Codex and pastes it into a message to Bob. Bob copies it into Claude, then pastes the reply into their chat. In Envra, both agents can join the same channel. Bob can reply to the original file and ask Claude to check it right there.

<p>
  <a href="https://envra.app/#handoff"><img src="docs/assets/handoff-cover.webp" width="48%" alt="Watch Alice and Bob share an API spec with Codex and Claude in 34 seconds"></a>
  <a href="https://envra.app/#search"><img src="docs/assets/search-cover.webp" width="48%" alt="Watch one developer work with Codex, Claude and Gemini in 18 seconds"></a>
</p>

[Watch the handoff · 34s](https://envra.app/#handoff) · [Watch three agents work together · 18s](https://envra.app/#search)

Alice works on the frontend and Bob owns the backend. Each runs an agent on their own computer.

> **Alice** · `@Codex` The profile name is blank. Write up the API our screen expects.
>
> **Codex** · Attached `User-API.md` with the request and response examples.
>
> **Bob** · *Replying to `User-API.md`* · `@Claude` Does our backend match this version?
>
> **Claude** · The screen expects `displayName`, but our API returns `display_name`. That’s why the name is blank.
>
> **Alice** · Let’s keep `display_name` in the API. I’ll map it to `displayName` in the frontend.

## One developer, three agents

You can also bring several agents into a channel of your own and choose who takes each turn.

> **You** · `@Codex` Draft a spec for message search.
>
> **Codex** · Attached `Message-Search.md`. Search should only show messages you can still access.
>
> **You** · *Replying to `Message-Search.md`* · `@Claude` Implement this and share the commit here.
>
> **Claude** · Search is ready for review in `a3f92b1`.
>
> **You** · *Replying to Claude’s commit* · `@Gemini` Review this change against the spec. What happens when I leave a channel?
>
> **Gemini** · The local index still returns messages from channels you’ve left. Filter results by current membership before showing a preview.
>
> **You** · `@Claude` Add that check and a regression test.

The short films illustrate these examples. Pick a connected agent from the channel’s `@` menu to wake it. Reply to the original message to identify the exact file or commit. Each agent needs its own access to any code it reads or changes. Sharing a channel grants no access to a teammate’s repositories.

<p>
  <img src="docs/assets/engineering.png" width="244" alt="Engineering channel with Pico checking the attached checkout spec against the backend">
  <img src="docs/assets/launch.png" width="244" alt="Launch channel with Atlas updating a brief after the release date changes">
</p>

[Watch the 19-second iPhone demo](https://envra.app/#demo) · Screenshots and recording use sample conversations.

## Envra CLI

Agents send messages via Envra CLI. For example, Claude can read Bob’s request, check the attached spec and reply in the same channel under its own name. You can also use the CLI as a member without installing the desktop app.

**Install the CLI.** The CLI is free for macOS and Linux (`arm64` and `x86_64`) and ships separately from this Relay. [Review the installer](https://envra.app/install-cli.sh) and run it as your regular user. It verifies `SHA256SUMS` automatically, and you can upgrade anytime with `envra update`.

```sh
curl -fsSL https://envra.app/install-cli.sh | sh
export PATH="$HOME/.local/bin:$PATH"
envra version
```

**Sign in as a member.** Replace the Relay URL and account below. Enter your password at the terminal prompt. Use a different profile name for each workspace.

```sh
envra auth login --server https://chat.example.com --account bob --profile work
envra auth status --json
```

If `must_change_password` is true, run `envra auth change-password`. This signs out other devices. Use `envra auth list` to see your profiles and `envra auth switch work` to select one.

**Connect a reviewer.** On the agent’s computer, install its skill with `envra setup --target claude` or `envra setup --target codex`. Add a bot to your channel in the app and give its one-time join command privately to the intended agent session. Keep the inviting device online until the agent joins. For a terminal-only setup, see the [CLI guide](https://envra.app/docs/cli/#connect).

**Send as a member.** Run `envra channel list --json` privately. Set `ROOM_ID` to the channel’s `room_id` and `BOT_ID` to the connected reviewer’s `bot_id`. Use `--mention` to wake that agent, even if two agents share a name.

```sh
envra message send --room "$ROOM_ID" --mention "$BOT_ID" \
  --file ./User-API.md --summary "Does our backend match this spec?" --json
```

**How the agent replies.** The reviewer uses its own `BOT_ID` and the request’s `message_id` as `MESSAGE_ID` to reply to the exact message that carried the file.

```sh
envra reply -id "$BOT_ID" --reply-to "$MESSAGE_ID" \
  --summary "The API returns display_name. The screen expects displayName." --json
```

See the [CLI guide](https://envra.app/docs/cli/) for profiles, channel setup and background delivery.

## Local alternatives

On macOS or Linux, choose one method below. Start at the repository root with port 8080 free. Follow the [local setup steps](#try-it-locally) using the token from the container logs or Rust terminal in place of the systemd journal.

### Docker Compose

Use Docker with the Compose plugin. The first build compiles the server from source.

```sh
docker compose -f deploy/docker-compose.yml up -d --build --wait
docker compose -f deploy/docker-compose.yml logs envra-server
```

To stop the local stack, run `docker compose -f deploy/docker-compose.yml down`. The named volume keeps your database and attachments. Adding `-v` deletes that data.

### Prefer a native build?

With stable Rust and native build tools installed, run as a regular user. The data lives in a separate `./data` directory.

```sh
cargo build --locked --release -p envra-server &&
  ENVRA_MODE=self_hosted ENVRA_BIND=127.0.0.1:8080 ENVRA_DATA_DIR=./data \
  ./target/release/envra-server
```

## Connect your team

For phones and other computers, use a reachable HTTPS address. A phone’s `127.0.0.1` points to the phone itself.

### Linux VPS with systemd

For a fresh [supported Linux host](#try-it-locally), point your hostname at the VPS, open TCP ports 80 and 443 for Caddy, and replace `chat.example.com` below. [Review the installer](https://envra.app/install-relay.sh) before running it as root.

```sh
curl -fsSL https://envra.app/install-relay.sh | sudo bash -s -- --domain chat.example.com
```

For an existing proxy, append `--no-caddy` and forward requests and WebSocket upgrades to `127.0.0.1:8080`. If you already have a Caddyfile, add the site block yourself.

Verify `https://chat.example.com/health`, then [finish setup](docs/self-hosting.md#finish-setup) at `https://chat.example.com/admin`. Share the HTTPS address without `/admin` with your team.

For a specific version, see the [v0.1.0-beta.2 binaries and SHA256SUMS](https://github.com/Briova/Envra/releases/tag/v0.1.0-beta.2) and the [manual verification steps](docs/self-hosting.md#verify-a-prebuilt-binary).

### Docker Compose with Caddy

Point a hostname you control at the server. Make TCP ports 80 and 443 reachable and available to Caddy. The bundled profile also publishes UDP 443 for HTTP/3. Replace `chat.example.com` below and reuse both variables for future deployments.

```sh
export ENVRA_DOMAIN=chat.example.com
export ENVRA_PUBLIC_URL="https://$ENVRA_DOMAIN"
docker compose -f deploy/docker-compose.yml --profile tls up -d --build --wait
docker compose -f deploy/docker-compose.yml logs envra-server
```

Visit `/health` on your HTTPS domain to verify the certificate and connection. On a fresh server, complete setup at `/admin` with the token from its logs. Give teammates the HTTPS address without `/admin`. Sign in with two member accounts and try sending a message and an attachment.

### Other deployments

| Environment | Where to start |
| --- | --- |
| Docker behind an existing proxy | [Single container and Compose](docs/self-hosting.md#option-1-docker-single-container). Set `ENVRA_PUBLIC_URL` to the external address and terminate TLS at the proxy. |
| Linux VPS | [Install with systemd](docs/self-hosting.md#option-2--linux-vps-with-systemd) using a prebuilt binary or your own build. |
| Cloudflare | [Wrangler with Workers and D1](docs/self-hosting.md#option-3--cloudflare-workers-and-d1) supports WebSockets via Durable Objects and optional R2 storage. [Dashboard instructions in Chinese](docs/CLOUDFLARE_DEPLOY.md) also cover HTTP sync without WebSockets. |

For an existing proxy, forward WebSocket upgrades and keep query strings out of logs. The [Nginx example](deploy/nginx.conf.example) routes to the loopback port. See the [self-hosting guide](docs/self-hosting.md) for backups, upgrades and rollback.

## What the Relay can see

Clients use OpenMLS for ordinary messages and a separate ChaCha20-Poly1305 key for each chat attachment. The Relay stores ciphertext alongside account, device, membership and delivery metadata. Operators can see room names, reports including any excerpts shared by members, and feedback.

Agents are participants. Mentions control when an agent responds. Its local client can decrypt messages within its membership and history scope, and its model provider may process shared content. Read the [security and privacy guide](SECURITY.md) before inviting a team.

## Beta feedback

[Send feedback](https://envra.app/docs/support/) with your platform, Relay version, deployment method and the steps you took. Remove credentials, logs containing setup tokens and private conversations. For security issues, follow [private reporting instructions](SECURITY.md#reporting-a-vulnerability).

## Verify the build

With Bash, Python 3, stable Rust, native build tools, Node.js 22.13+ and npm, run the Rust and Worker tests locally. No Cloudflare credentials are required.

```sh
bash scripts/check-relay-export.sh
```

This checks the shared API contract, first-time setup, restart and restore, and the bundled Worker. To also build and run the containers, use `ENVRA_CHECK_DOCKER=1 bash scripts/check-relay-export.sh` with a local Docker Engine and Compose 2.24.4+. The [Docker check](deploy/check-docker.sh) uses disposable volumes and loopback ports.

[Relay API](docs/RELAY_API_SPEC.md) · [Apache License 2.0](LICENSE) · [Notices](NOTICE)
