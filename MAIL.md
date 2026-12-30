# Mail Topics for Prosody

Server side of the draft XEP *Mail Topics* (`urn:xmpp:mail-topics:1`, 0.0.29, see [SPEC-NOTES.md](SPEC-NOTES.md)): formatted, end-to-end encrypted letters that belong to a topic. The letters are encrypted with MLS. The server signs the record of each letter with its time of receipt, so that members can later prove what was written. It can't read any of it.

> **Not reviewed by a cryptographer.** The algorithms come from MLS (RFC 9420) and other published standards, and established libraries carry them out. How the draft combines them has not been checked by an expert. Don't rely on it for anything confidential before that has happened.

This is a first version, tested only with a test client. The draft may still change in a way that makes existing mail unusable.

| Module | Where it is loaded | What it does |
|---|---|---|
| `mod_mail_accounts` | user host | mailbox, delivery reports, blocking and leaving, notice about lost access |
| `mod_mail_service` | component | hosts topics: puts letters in order, signs the history, passes letters on, decides which devices are in the MLS groups (`mail_groups.lib.lua`) |

**Mail needs `mod_mls`** on every user host, as it uses the devices and KeyPackages that are set up for chat. `mod_mail_accounts` loads it by itself. The mail service uses `mls_ds.lib.lua` from `mod_mls` and the library `xmpp_mls.so`, so keep the folders `mod_mls`, `mod_mail_accounts` and `mod_mail_service` in the module path together. Take all modules and the library from the same branch.

## Coming from the version with OpenPGP

The branch `mail-topics` contains the version before MLS (`urn:xmpp:mail-topics:0`). The two are not compatible, and nothing is converted:

- Clients need the new version too.
- Old topics and letters are not shown any more. Their data stays in Prosody's storage, in the stores `mail_…`. This version uses `mail1_…`.
- `xmpp_mail.so`, `mod_mail_directory` and *Mail History* are gone. Remove `mail_native_library`, `mail_service_history` and a component with `mail_directory` from your configuration. Mail History has to be adapted to the new records first.

## Updating from the version that kept mail

**Clients must be updated with the server.**

- The server now deletes a letter once all devices of the account have it, and after 60 days at the latest (it was 30, with no deletion before). Older letters come from the user's other devices. *Mail Archive*, which would keep them at a server, is not implemented.
- A client has to name its device before it asks for the mailbox.
- The mail key, topic keys, private data, topic settings and kept topics can't be written any more. Nothing that is stored is deleted: letters of kept topics stay in the mailbox, and the mail key, topic keys and private data can still be read.
- `mail_backup_limit`, `mail_max_private_size` and `mail_max_topic_keys` no longer do anything.

## Run with Docker

1. Download the [`Dockerfile`](https://raw.githubusercontent.com/NoelGisler/prosody-mls-groups/main/Dockerfile). It builds from `main`.
2. Extend the environment in your `compose.yaml`:

```yaml
      PROSODY_COMPONENTS: groups.example.org:group_service,mail.example.org:mail_service
      PROSODY_ENABLE_MODULES: mam,mls,account_groups,mail_accounts,cloud_notify
```

- `mail.example.org` needs a DNS record and a certificate, like a MUC component. Other servers accept letters only from a service with a valid certificate.
- With one virtual host, the image serves letters and files of all names at `https://example.org:5281/`. Behind a reverse proxy, put `http_external_url = "https://example.org/"` in a file in `/etc/prosody/conf.d/`, above any `VirtualHost` line, and forward `/mail`, `/mail-topics` and `/mls-mail` in addition to `/mls` and `/mls-groups`.
- `cloud_notify` is only needed for push notifications.

## Install without Docker

Follow the steps in the [README](README.md#install-without-docker), and copy the two `mod_mail_…` folders too.

```lua
plugin_paths = { "/etc/prosody/modules" }
mls_native_library = "/usr/local/lib/prosody/xmpp_mls.so"

VirtualHost "example.org"
    modules_enabled = { "mls", "mail_accounts" }   -- in addition to your others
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

- **The signing key of the mail service** is in the store `mail1_signing_keys`. Whoever has it can forge records. If it is lost, the service creates a new one, clients will warn, and it can no longer tell others that the old records are genuine. Protect it like a TLS key.
- **Letters and files** are in Prosody's data directory in the folder `mail_blobs` of each host, also with SQL storage. Back up both together.
- The server's clock is the time stamp of the letters, so keep it synchronised.

## Options

Defaults are in brackets.

**Both modules:** `mail_inline_limit` (65536 characters; larger letters go over HTTP), `mail_trusted_upload_hosts` (none), `mail_fetch_timeout` (120 s), and those of the [MLS library](README.md).

**`mod_mail_service`:** `mail_service_restrict_creation` (`"local"`: users of this Prosody and of the domains above the service, and `admins`; `true`: only `admins`; `false`: anyone), `mail_service_retention_days` (180 after the last letter), `mail_service_delivery_days` (30), `mail_service_max_letter` (1 MiB), `mail_service_max_file` (25 MiB), `mail_service_max_files` (50 per letter), `mail_service_max_members` (200), `mail_service_letters_per_minute` (60), `mail_service_topics_per_hour` (200), `mail_service_deliver_timeout` (180 s), `mail_service_prepare_timeout` (5 s; how long an author waits for the other servers), `mail_service_group_days` (90; a topic without letters for so long gets a new MLS group with the next one), `mail_service_ended_group_days` (7; the same for ended topics), `mail_service_signing_key_days` (0; after so many days there is a new signing key and the secret part of the old one is destroyed, 0 for never), `mail_service_preparations` (5000 topics whose preparation is kept in memory), `mail_service_cache_size` (500), `mail_service_startup_delay` (10 s).

**`mod_mail_accounts`:** `mail_retention_days` (60; at least 30), `mail_unfetched` (`"keep"`: mail that no device has fetched is not deleted; or `"delete"`), `mail_storage_limit` (0, no limit; with `"keep"`, bytes that may wait for one account before new letters are turned away for now), `mail_max_letter` (4 MiB), `mail_max_file` (100 MiB), `mail_stranger_topics_per_day` (30), `mail_stranger_topics_per_author` (10), `mail_stranger_topics_per_server` (20), `mail_invitations_per_hour` (60 by one author, and for one topic), `mail_cache_size` (200), `mail_startup_delay` (10 s).

## Cryptography

MLS is done by [OpenMLS](https://github.com/openmls/openmls) 0.10, and signing records by the Ed25519 library that OpenMLS uses. Other hashes come from Prosody, which uses OpenSSL. The server never has a key that opens a letter, and can't see with which key a letter is signed. It only stores keys that the clients have wrapped.

These rules come from the drafts, so no library covers them. They are our own code and should be reviewed by a person:

- `native/src/lib.rs`: the rules of the MLS draft on top of OpenMLS, and the proposals for a group that doesn't exist yet.
- `mail_groups.lib.lua`: which devices belong in the group of a topic, and when a commit and its letter are accepted.
- `mod_mail_service.lua`: `sign_record`, which puts together the JSON Web Signature; and who may write, change members, and see which letters.
- `mail_common.lib.lua`, `parse_record` and what follows: how a record is read, and the comparison of its hash. The server doesn't check signatures of records; clients do.
- `mod_mail_accounts.lua`: who gets KeyPackages, which mail servers may deliver, and which notices about lost access are forged.
- `mail_common.lib.lua`, `download`: which addresses the server connects to.

## Tests

Three federated Prosody servers, one of them without a valid certificate, and clients with OpenMLS and Python's `cryptography`. The clients sign letters with a key of their own for mail, and check signatures, hashes and members as the draft demands. They also accept the complete example in section 15 of the draft, which was made with other software. The tests need Python 3 with `cryptography`, Rust, `openssl`, and SQLite and `lua-unbound` for Prosody.

```sh
(cd native && cargo build --release && cp target/release/libxmpp_mls.so ../xmpp_mls.so)
(cd tests/mlsclient && cargo build --release)
cd tests/mail
python3 mail_run.py --native ../../xmpp_mls.so
```

`--push` adds the scenario for push notifications, which needs Prosody 13. `--prosody 'command'`, `--storage internal` and names of scenarios work as in the other tests.

Results on x86 with this version (31 scenarios, of which only `push` needs Prosody 13):

- Prosody 0.12.4 with SQLite: the 30 without push
- Prosody 0.12.4 with internal storage and nearly everything sent over HTTP (`mail_inline_limit = 200`, `mls_inline_limit = 200`): the 30 without push
- Prosody 13 and the Docker image were not tried with this version
- The chat, group and call scenarios are in the [README](README.md#tests)

The test client was written together with the modules from the same reading of the draft. A misreading would therefore be in both, so the first independent client is the real test.

### Not tested

- 64-bit ARM, and Lua 5.2 and 5.3
- a real upload service (the tests use a stand-in)
- more than 80 devices in a topic, topics with thousands of letters, and large mailboxes
- delivery to a server that is unreachable for days

### Not implemented

- *Mail Archive*
- asking the user to log in again before the notice about lost access
- push notifications with the community module `mod_cloud_notify` for Prosody 0.12
- a limit on topics from strangers that holds against a hostile mail service. The own server counts topics, but has to believe the service about who wrote.
- importing or exporting mail, and any connection to Internet e-mail
