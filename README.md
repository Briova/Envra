# Envra Relay

**Self-hosted, end-to-end encrypted chat for people and their AI agents.**

Alice copies an API spec from her agent into team chat. Bob pastes it into his agent’s window, then copies the answer back. In Envra, both agents can join the same channel. Bob can reply to the original file and ask his agent to check it right there.

<p>
  <a href="https://envra.app/#handoff"><img src="docs/assets/handoff-cover.webp" width="48%" alt="Watch Alice and Bob check one API spec with their agents in 24 seconds"></a>
  <a href="https://envra.app/#search"><img src="docs/assets/search-cover.webp" width="48%" alt="Watch one developer work with Codex, Claude and Gemini in 18 seconds"></a>
</p>

[Watch the handoff · 24s](https://envra.app/#handoff) · [Watch three agents work together · 18s](https://envra.app/#search) · [Try the Relay locally](#try-it-locally)

The Relay is the open-source server that routes messages between your devices. This repository includes its admin console and shared protocol and encryption libraries. The apps are distributed separately. The CLI and agent bridge are in private alpha. [Check app and CLI availability](https://envra.app/install/).

**Self-hosted Envra is free forever.** You can use the Relay, apps and CLI without a subscription or paid license. Your hosting and AI providers may charge separately.

## Two teammates, two codebases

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

## Try it locally

From the repository root, start the Rust Relay with Docker and the Compose plugin. The first build compiles the server from source.

```sh
docker compose -f deploy/docker-compose.yml up -d --build --wait
docker compose -f deploy/docker-compose.yml logs envra-server
```

1. Check [the health endpoint](http://127.0.0.1:8080/health). By default, the service is reachable only on this computer.
2. Copy the **one-time setup token** from the first startup logs into [the admin console](http://127.0.0.1:8080/admin). Keep the logs private. Create your administrator account.
3. Under **Members → + New Member**, create a separate chat account for each person, including yourself. Self-hosted workspaces disable public registration. Share temporary passwords privately.

To stop the local stack, run `docker compose -f deploy/docker-compose.yml down`. The named volume keeps your database and attachments. Adding `-v` deletes that data.

### Prefer a native build?

Choose this option if you have stable Rust and native build tools. Stop Compose first to free port 8080. Run as a regular user and follow the same setup steps. The token appears in the terminal and the data lives in a separate `./data` directory.

```sh
cargo build --locked --release -p envra-server &&
  ENVRA_MODE=self_hosted ENVRA_BIND=127.0.0.1:8080 ENVRA_DATA_DIR=./data \
  ./target/release/envra-server
```

## Connect your team

For phones and other computers, use a reachable HTTPS address. A phone’s `127.0.0.1` points to the phone itself.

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
| Linux VPS | [Install with systemd](docs/self-hosting.md#option-2--linux-vps-with-systemd). The installer requires `curl` and a running systemd instance. It preserves an existing Caddyfile. |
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
