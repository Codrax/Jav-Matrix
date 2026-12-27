# Jav-Matrix

Part of **Jav**, a local-first voice assistant. This module gives every Jav your Matrix chats, end-to-end encrypted
ones included: it links to the Jav proxy like a device and offers the `message` capability. Ask "Jav, any new
messages?", "what did Ana say?", "mark everything as read", "send Ana a message that I'm on my way".

- **Your account, Jav's own device.** Jav signs in with your password as a new device called "Jav" and signs that
  device with your account's self-signing key, so your other clients show it as verified.
- **The recovery key is required.** Jav reads room keys from your key backup, which needs your recovery key (Element:
  Settings → Security → Secure Backup). Without it, or with a wrong one, Jav doesn't use the account and signs its
  device out again. Jav never resets your backup or your keys.
- **Sending is off by default.** At Ask, Jav shows the message on your screen with Send / Don't send first; at Enable it
  sends at once. Room keys for what Jav sends go to the room's devices (Olm) and into your backup.
- No Matrix library: the encryption (Megolm, Olm, secret storage, the key backup) is written on the JDK's own X25519,
  Ed25519, AES and HMAC.

## Setup
```bash
./gradlew :service:run --args="--proxy https://your-proxy:7720"   # first start prints the block for the proxy's cap.conf
```
Then add your accounts to `matrix-accounts.conf` (made on first start, readable only by you):
```ini
default = me

[me]
user = @you:matrix.org
password = your password
recovery_key = EsTc 9ZHg …
```
`--check` signs in, checks the recovery key and lists your latest chats. To let Jav send, add to `matrix.conf`:
```ini
[levels]
message.send=on
```

## Actions
See [PROTOCOL.md](PROTOCOL.md): `message.viewaccounts`, `message.viewchats`, `message.readchat`,
`message.markallasread`, `message.send`.
