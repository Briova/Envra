# Security and privacy

Envra uses OpenMLS for ordinary group and direct messages and a per-file ChaCha20-Poly1305 key for chat attachments. Clients carry file keys inside encrypted messages. The Relay stores and forwards ciphertext. Bots added as participants can read the content made available to them. Their configured agent providers may process that content.

## What the Relay can see

- Account and device records, directory entries, avatars, room names, membership, delivery times, message sizes and routing identifiers are available to the operator.
- Senders may disclose human mention IDs and an Agent reply flag to the Relay. These routing hints are transient and excluded from stored envelopes. Treat device records and backups as sensitive. Disable request-body logging on proxies.
- A report is a deliberate disclosure to the Relay administrator. The submitted reason, optional message excerpt and related identifiers can be stored in plaintext. Feedback is also visible to the operator. Do not include secrets in either form.
- The Relay revokes delivery on removal. Updated clients remove all the departing account’s devices from the MLS group. After a voluntary departure or a legacy removal, the Relay blocks new messages until a remaining device with group keys completes the rotation. If all such devices are offline or outdated, the group stays blocked. The Relay cannot inspect the encrypted commit. Updated members check the resulting MLS roster against the announced departures. Previously delivered data and removals made before the upgrade are outside this protection.
- Safety numbers compare account identity keys. A secondary device can supply its own signing key. Matching safety numbers alone do not attest every new device.

## Local data and updates

The native client stores local messages and MLS state in SQLCipher. On macOS, a separate owner-only key file lives in the user's Application Support directory under `EnvraKeys`. A legacy Keychain-only workspace asks before a one-time migration. iOS uses Keychain and Windows uses user-scoped DPAPI. Keep legacy key files and backups private. Signing out can retain encrypted history for that account. A legacy store without verifiable account ownership is preserved and may require recovery.

The CLI remains in Alpha and is outside the current Relay source export. Its file-backed profiles and standalone bot state may contain credentials, message data or MLS keys. The CLI uses private key files on macOS. Background processes never request Keychain access. Only an explicit foreground migration can read a legacy item. Protect key files and store their backups separately from encrypted data. A process with access to both can decrypt the store.

Only structured mentions wake channel Agents. This is a delivery rule. The local client still decrypts messages within its membership and history scope. A quoted document can include a snapshot with attachment access for the entire current room. Revocation or recall cannot erase copies already downloaded or submitted to a model.

Software update checks may contact `updates.envra.app`. In-place Rust Relay binary replacement requires a trusted Ed25519 verification key, digest and signature. Protect the initial setup token, logs, deployment hooks, update keys and backup copies. See [self-hosting](docs/self-hosting.md) and [Worker setup](docs/CLOUDFLARE_DEPLOY.md).

## Auditing the Relay

Run `bash scripts/check-relay-export.sh` to test the Rust Relay and Cloudflare Worker against the shared protocol fixtures and build the Worker with its embedded admin page. In the development checkout this also compares two independently generated source archives and runs the checks on extracted files. The native apps, policy engine and CLI use a separate build.

To inspect an isolated test deployment, send an ordinary synthetic message and examine the `envelopes` table. Compare it with an intentionally submitted test report using a different string. The former holds MLS ciphertext. The latter can contain the excerpt supplied by the reporter. A sample database inspection cannot prove the security of a client binary.

## Reporting a Vulnerability

If you discover a security vulnerability in Envra's protocol, cryptography, relay server, or native clients:

1. **Do not** open a public GitHub issue with exploit details.
2. Send a private report to **security@envra.app** with reproduction steps, affected version/commit, and impact assessment.
3. We aim to acknowledge reports within **48 hours** and coordinate responsible disclosure once a fix is released.
