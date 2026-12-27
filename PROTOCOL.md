# Jav-Matrix protocol

A device of the proxy (platform `matrix`, see ../Jav-DCM/PROTOCOL.md for the link). One capability, `message`.
Empty arguments mean "not given". `account` = an account's name from matrix-accounts.conf, its user id or a part of it;
`all` = every account. `chat` = a room's name or alias, or a person's name for a direct chat.

| Action | Arguments | Result |
|---|---|---|
| `message.viewaccounts` | – | `accounts: [{name, user, default?, chats?, unread?, problem?}]`, `problems?` |
| `message.viewchats` | `search?` (words in the chat's name), `account?` (default: every account), `unread?` ("true"), `limit?` (15) | `chats: [{chat, last, unread?, direct?, account?}]` latest message first, `total` |
| `message.readchat` | `chat, account?` (default: every account), `limit?` (15) | `chat, account, messages: [{from ("you" for the owner), at, text}]` oldest first, decrypted; marks the chat read |
| `message.attachments` | `chat, account?, limit?` (50 messages) | `chat, count, attachments: [{name, kind picture/file/video/audio, type, size, from, at}]` newest first |
| `message.saveattachments` | `chat, name?` (words of a file name, or picture / video / audio; `all` = up to 10; empty = the newest), `account?`, `limit?` | `chat, files: [{name, kind, type, size, from, at, base64}]` (≤ 20 MB together; encrypted rooms decrypted: AES-256-CTR, sha256 checked). The brain writes them on the owner's device |
| `message.markallasread` | `account?` (default: the default account; `all` = every one) | `marked: {account: chats}` |
| `message.delete` | `chat, text?, account?` | `deleted, chat, account`: the owner's own newest message (or the newest with those words) redacted for everyone. **Off by default** (owner) |
| `message.send` | `chat, text, account?` (default: the default account) | `sent, chat, account, encrypted, event` — **off by default** |

`message.send` follows its level: at Ask it answers "CONFIRM: …" until sent again with `_confirmed: true` (the owner's Send on screen).
Messages Jav can't decrypt yet (their key isn't in the backup) read as "[can't decrypt: …]".
