# Jav-Matrix

Part of **Jav** ("YOU-DEVICE"). The owner's Matrix chats for every brain: a proxy device (platform `matrix`) with the
`message` capability. Architecture: `../CLAUDE.md`. Protocol: **PROTOCOL.md**.

## Layout
```
service/src/main/kotlin/jav/matrix/
  Crypto.kt            JDK-only E2EE: base64/base58, HKDF, AES-CTR/CBC, X25519/Ed25519 (raw keys via fixed-seed keygen),
                       canonical JSON, recovery keys + passphrases, SSSS, key backup (both ways), Megolm ratchet
                       (libolm's advance / advance_to), Inbound/OutboundSession, Olm pre-key messages (sending only)
  Http.kt              client-server API on java.net.http (429 retries), .well-known discovery
  MatrixAccount.kt     login as device "Jav", recovery key check, device keys + cross-signing, /sync room list,
                       backup-backed decryption, sending (Megolm + Olm key sharing + backup of our keys)
  MatrixCapability.kt  matrix-accounts.conf (Accounts, one sync thread per account) and the actions
  Main.kt              CLI: --dir, --proxy, --listen, --name, --check, --pairing, --debug-ui (DcmDebugScreen)
```
A `DcmEngine` from `../Jav-DCM` (includeBuild). Build and test in a scratch copy with Jav-DCM next to it.

## Decisions (owner)
- "Uses the Matrix login account; it needs a decrypt key to decrypt messages, else we won't accept the login and no
  account reset": password login creates device "Jav"; the recovery key (or Security Phrase) must open secret storage
  and the current key backup (its public key is checked), else the new device is logged out and the account refused
  until the file changes. Nothing ever creates a new backup or new cross-signing keys.
- Room keys are read from the key backup (the owner's other clients back up what they receive), fetched per session on
  demand and kept in memory only. Jav doesn't receive Olm (no one-time keys uploaded): others' clients don't send it
  keys, the backup has them.
- Sending in encrypted rooms: an outbound Megolm session per room (rotated by the room's rotation settings), shared by
  Olm pre-key messages with every verified-signature device in the room, and put in the backup.
- Jav's device signs itself with the self-signing key from secret storage, so it shows as verified.
- viewchats / readchat cover every account unless one is named; markallasread and send use the default account.
- message.send is off by default (Jav-DCM `Levels.DEFAULTS`); its level decides: Ask = the brain's popup, Enable = at once.
- matrix.conf, matrix-accounts.conf, data_matrix/ (access tokens, device keys), *.p12: private, gitignored. Never commit.
- **Untested against a real homeserver** (no test account): the crypto is checked by round trips, the RFC 5869 HKDF
  vector and Bob's side of Olm written in the test.
- **Notifications** (owner: "push to the notification stack when something new happens … pick how often to check and
  enable/disable this altogether for each module in the conf"): `[notifications] enabled=on|off, every=30s|5m|1h` in
  matrix.conf (Jav-DCM `NotifySettings`, written into the file when missing); new messages from others (seen by the sync, batched per chat every 1 min by default), pushed with `DcmEngine.notify` into the
  proxy's bucket (Jav-CAP), where the brains read them for recaps.
- **Files** (owner, 2026-12-27: "can I download files from matrix?"): readchat names them ("[a file: report.pdf]", "[a picture: …]",
  voice messages apart from audio files); `message.attachments` lists the recent ones, `message.saveattachments` hands them to the brain
  as base64 (like email attachments). Media through authenticated media (`/_matrix/client/v1/media/download`, Matrix 1.11), else the old
  `/_matrix/media/v3/download`; encrypted ones decrypted with the message's `file` key (`MatrixAccount.decryptFile`, AttachmentTest).
- `message.delete {chat, text?}` (owner, 2026-12-27: off by default): redacts the owner's own newest message (or the newest with
  those words) for everyone.
