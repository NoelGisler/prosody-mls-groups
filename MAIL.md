# Mail Topics for Prosody

Server side of two draft XEPs:

- *Mail Topics* (`urn:xmpp:mail-topics:0`, 0.0.10): formatted, end-to-end encrypted letters that belong to a topic. New members can get the earlier letters.
- *Mail History* (`urn:xmpp:mail-history:0`, 0.0.2), optional: members can continue a topic with its history after its server has deleted it or is gone. `mail_service_history = false` switches it off. Mail works without it.

> **Not reviewed by a cryptographer.** The algorithms come from OpenPGP (RFC 9580) and are done by an established library. How the drafts combine them has not been checked by an expert. Don't rely on it for anything confidential before that has happened. The drafts list what has to be reviewed, in section 17.5 of Mail Topics and 10.3 of Mail History.

This is a first version, tested only with a test client. The drafts may still change in a way that makes existing mail unusable.

| Module | Where it is loaded | What it does |
|---|---|---|
| `mod_mail_accounts` | user host | keys and their backup, mailbox, topic settings, blocking, archive of whole topics, notice about lost access |
| `mod_mail_service` | component | hosts topics: puts letters in order, signs the history, passes letters on. Mail History is in its file `mail_history.lib.lua`. |
| `mod_mail_directory` | component, optional | part of Mail History: remembers which keys mail services have had |
| `xmpp_mail.so` | loaded by the two components | lets Prosody call the OpenPGP library |

`mod_mail_accounts` and `mod_mail_directory` use a file from `mod_mail_service`, so keep all three folders in the module path. Mail doesn't need the modules for chat, and chat doesn't need these.

## Run with Docker

1. Mail is on the branch `mail-topics`. Download the [`Dockerfile` of this branch](https://raw.githubusercontent.com/NoelGisler/prosody-mls-groups/mail-topics/Dockerfile) and use it instead of yours. The one from `main` doesn't build `xmpp_mail.so`, and `mail_service` doesn't start without it.
2. In this file, replace `#main` with `#mail-topics`.
3. Extend the environment in your `compose.yaml`:

```yaml
      PROSODY_COMPONENTS: groups.example.org:group_service,mail.example.org:mail_service
      PROSODY_ENABLE_MODULES: mam,mls,account_groups,mail_accounts,cloud_notify
```

- `mail.example.org` needs a DNS record and a certificate, like a MUC component. Other servers accept letters only from a service with a valid certificate.
- With one virtual host, the image serves letters and files of both names at `https://example.org:5281/`. Behind a reverse proxy, put `http_external_url = "https://example.org/"` in a file in `/etc/prosody/conf.d/`, above any `VirtualHost` line, and forward `/mail` and `/mail-topics`.
- If the log says that `xmpp_mail` was not found, the image was built with the wrong `Dockerfile`.
- `cloud_notify` is only needed for push notifications.

## Install without Docker

Follow the steps in the [README](README.md#install-without-docker), copy the three `mod_mail_…` folders too, and build the second library:

```sh
cd native-mail
cargo build --release --locked
cp target/release/libxmpp_mail.so ../xmpp_mail.so
```

```lua
plugin_paths = { "/etc/prosody/modules" }
mail_native_library = "/usr/local/lib/prosody/xmpp_mail.so"

VirtualHost "example.org"
    modules_enabled = { "mail_accounts" }   -- in addition to your others
    http_external_url = "https://example.org:5281/"

Component "mail.example.org" "mail_service"
    name = "Mail"
    http_external_url = "https://mail.example.org:5281/"
```

## Name of the service

The service can be directly below the domain of your users or further down, such as `mail.xmpp.example.org` for users at `example.org`. Clients find it through the list of services (disco#items) of `example.org`. Prosody itself lists only components directly below a domain, so `mod_mail_accounts` adds the others. If the service runs in another Prosody than the accounts, add it by hand to the `VirtualHost`: `disco_items = { { "mail.xmpp.example.org", "Mail" } }`.

## Attachments

Clients upload attachments and large letters with HTTP File Upload (XEP-0363), so you need a service for that, such as Prosody's `http_file_share`. The mail service fetches each file once from there and keeps its own copy. The members' servers then fetch it from the mail service.

Prosody therefore has to reach these HTTPS addresses itself. So that nobody can use it to look into your internal network, it refuses names that lead to private addresses. If your upload service or another of your own mail hosts has a private address as seen from Prosody, which is common behind a router and in Docker, name it: `mail_trusted_upload_hosts = { "upload.example.org" }`. Hosts in the same Prosody hand each other files directly and don't need this.

## Back up

- **The key of the mail service** is in the store `mail_service_keys`. Whoever has it can forge the history of topics. If it is lost, the service creates a new one, and clients will warn. Protect it like a TLS key.
- **Letters and files** are in Prosody's data directory in the folder `mail_blobs` of each host, also with SQL storage. Back up both together.

## Options

Defaults are in brackets.

**All modules:** `mail_native_library` (otherwise `require "xmpp_mail"`), `mail_inline_limit` (65536 characters; larger letters go over HTTP), `mail_trusted_upload_hosts` (none), `mail_fetch_timeout` (120 s).

**`mod_mail_service`:** `mail_service_history` (true; offer Mail History), `mail_service_restrict_creation` (`"local"`: users of this Prosody and of the domains above the service, and `admins`; `true`: only `admins`; `false`: anyone), `mail_service_retention_days` (180 after the last letter), `mail_service_delivery_days` (30), `mail_service_max_letter` (1 MiB), `mail_service_max_file` (25 MiB), `mail_service_max_files` (50 per letter), `mail_service_max_members` (200), `mail_service_letters_per_minute` (60), `mail_service_topics_per_hour` (200), `mail_service_deliver_timeout` (180 s), `mail_service_directories` (none; the key directories to register with, only with Mail History), `mail_service_cache_size` (500), `mail_service_startup_delay` (10 s).

**`mod_mail_accounts`:** `mail_retention_days` (30), `mail_unfetched` (`"keep"`: mail that no device has fetched is not deleted; or `"delete"`), `mail_backup_limit` (500 MiB per account for topics that the user wants to keep), `mail_max_letter` (4 MiB), `mail_max_file` (100 MiB), `mail_max_private_size` (1 MiB), `mail_stranger_topics_per_day` (30), `mail_directory_lookups_per_hour` (60), `mail_cache_size` (200), `mail_startup_delay` (10 s).

**`mod_mail_directory`:** `mail_directory_check_days` (7). To run one, add `Component "keys.example.org" "mail_directory"`. It writes the fingerprint of its certificate to the log.

## Cryptography

Creating the service's key, signing and checking signatures is done by [rPGP](https://github.com/rpgp/rpgp) 0.23.1. Hashes come from Prosody, which uses OpenSSL. The server can't read letters: it never has a user's key other than as an encrypted backup.

These rules come from the drafts, so no library covers them. They are our own code and should be reviewed by a person:

- `native-mail/src/lib.rs`: which kind of key and signature is created and accepted.
- `mail_common.lib.lua`, `parse_record` and what follows: how a record is read, and the comparison of its hash.
- `mod_mail_service.lua`: who may write, change members, see which letters, and hand over keys; and `mail_history.lib.lua`: how a deleted topic is brought back and checked.
- `mod_mail_accounts.lua`: which mail servers may deliver, and which notices about lost access are forged.
- `mail_common.lib.lua`, `download`: which addresses the server connects to.

## Tests

Three federated Prosody servers, one of them without a valid certificate, and clients that use OpenPGP.js, a different library from the server's. The tests need Python 3, Node.js, `openssl`, and SQLite and `lua-unbound` for Prosody.

```sh
cd tests/mail
npm ci
python3 mail_run.py --native ../../xmpp_mail.so
```

`--push` adds the scenario for push notifications, which needs Prosody 13. `--prosody 'command'`, `--storage internal` and names of scenarios work as in the other tests.

Results on x86 with this version (25 scenarios, of which only `push` needs Prosody 13):

- Prosody 0.12.4 with SQLite: the 24 without push
- Prosody 0.12.4 with internal storage and nearly everything sent over HTTP (`mail_inline_limit = 200`): the 24 without push
- Prosody 13 from the official image with SQLite, and with internal storage and nearly everything over HTTP: all 25

One of the scenarios uses a mail service without Mail History. The image from the `Dockerfile` passed with the version before the draft was split, and the 29 chat and group scenarios without LiveKit passed on that version, too. Neither the libraries nor the chat modules have changed since.

The test client was written together with the modules from the same reading of the draft. A misreading would therefore be in both, so the first independent client is the real test.

### Not tested

- 64-bit ARM, and Lua 5.2 and 5.3
- a real upload service (the tests use a stand-in)
- topics with many members or thousands of letters, and large mailboxes
- delivery to a server that is unreachable for days

### Not implemented

- asking for the password again before the mail key is replaced
- replacing the key of the mail service. The code can hold several, but there is no command for it.
- push notifications with the community module `mod_cloud_notify` for Prosody 0.12
- publishing the content of a key directory as a signed file
- a limit on topics from strangers that holds against a hostile mail service. The own server counts topics, but has to believe the service about who wrote.
- importing or exporting mail, and any connection to Internet e-mail
