# MLS encryption and account-based groups for Prosody

Server side of the two draft XEPs *MLS End-to-End Encryption* (`urn:xmpp:mls:0`, 0.0.6) and *Account-Based Group Chat* (`urn:xmpp:groups:0`, 0.0.3).

| Module | Where it is loaded | What it does |
|---|---|---|
| `mod_mls` | user host | devices, linking, recovery data, KeyPackages, encrypted one-on-one chats |
| `mod_account_groups` | user host | group list, invitations, delivery to all devices, archive, gap filling |
| `mod_group_service` | component | hosts groups: members, roles, message log, moderation, MLS state |
| `xmpp_mls.so` | loaded by the modules | lets Prosody call OpenMLS |

`mod_group_service` also uses a file from `mod_mls`, so keep both folders in the module path even on a server that only hosts groups.

Clients have to follow the same versions of the two documents. This is a first version, tested only with a test client. Try it on a test server before a real one, and see "Not tested" and "Not implemented" below.

## Run with Docker

The [`Dockerfile`](Dockerfile) adds the modules to the official image [`prosodyim/prosody:13.0`](https://prosody.im/doc/docker). It fetches them from this repository and compiles the library for the processor it is built on, so you only need that one file. Put it in the folder of your `compose.yaml`:

```yaml
services:
  prosody:
    build: .
    restart: unless-stopped
    ports: ["5222:5222", "5269:5269", "5281:5281"]
    volumes:
      - ./data:/var/lib/prosody
      - ./certs:/etc/prosody/certs
    environment:
      PROSODY_VIRTUAL_HOSTS: example.org
      PROSODY_COMPONENTS: groups.example.org:group_service
      PROSODY_ENABLE_MODULES: mam,mls,account_groups
      PROSODY_ARCHIVE_EXPIRY_DAYS: "60"
```

- If you already have a Dockerfile based on that image, put the first part of ours, up to `cargo build`, at its top, and the lines from `COPY --from=build` on after your own `FROM`.
- To update, run `docker compose build --pull` and `docker compose up -d`. This takes the newest state of the `main` branch. To stay on one version, replace `#main` with `#` and a full commit ID.
- If you already run the official image, keep your volumes and settings. Replace `image:` with `build:`, and add the component and the modules to your existing values. Back up the data first.
- The image deletes archived messages after 7 days unless `PROSODY_ARCHIVE_EXPIRY_DAYS` says otherwise. A device that is offline for longer misses them.
- `groups.example.org` needs a DNS record and a certificate, like a MUC component.
- With one virtual host, the image serves large MLS objects of both names at `https://example.org:5281/`. Behind a reverse proxy, put `http_external_url = "https://example.org/"` in a file in `/etc/prosody/conf.d/`, above any `VirtualHost` line, and forward `/mls` and `/mls-groups`.
- Your own modules still go into `/etc/prosody/modules`. If you set `PROSODY_PLUGIN_PATHS` yourself, include `/usr/local/share/prosody-mls-groups`.
- The older image `prosody/prosody` is from 2021 and contains Prosody 0.11, which these modules don't support.

## Install without Docker

Needs Prosody 0.12 or 13 and `mod_mam`. SQL storage is advisable, because Prosody's internal storage keeps at most 10,000 archived items per account or group.

1. Copy the three folders in `modules/` to a directory such as `/etc/prosody/modules`.
2. Build `xmpp_mls.so` as described below, and copy it to a directory such as `/usr/local/lib/prosody/`. `prosodyctl about` shows which Lua version Prosody uses. When you update, always replace the modules and the library together.
3. Extend the configuration:

```lua
plugin_paths = { "/etc/prosody/modules" }
mls_native_library = "/usr/local/lib/prosody/xmpp_mls.so"

VirtualHost "example.org"
    modules_enabled = { "mls", "account_groups" }   -- in addition to your others
    http_external_url = "https://example.org:5281/"

Component "groups.example.org" "group_service"
    name = "Groups"
    http_external_url = "https://groups.example.org:5281/"
```

4. The component needs a DNS record and a certificate that covers its name, like a MUC component.
5. Large MLS objects, such as the member tree of a big group, are served over HTTPS from both names. Set `http_external_url` for each host as above, not once globally, because Prosody picks the host by name. Without HTTPS the modules log a warning and send these objects inside stanzas, which can exceed a server's stanza size limit.
6. Restart Prosody and look for warnings from these modules in the log.

Checking a commit blocks Prosody briefly: 0.04 s in a group of 200 devices and 0.15 s in one of 1,000, measured in the test container.

## Options

Defaults are in brackets.

**`mod_mls` and `mod_group_service`:** `mls_native_library` (otherwise `require "xmpp_mls"`), `mls_inline_limit` (65536 bytes; larger objects go over HTTP), `mls_max_blob_size` (4 MiB), `mls_blob_lifetime_days` (30), `mls_commit_retention_days` (90), `mls_external_commits_per_hour` (6), `mls_iq_timeout` (30 s).

**`mod_mls`:** `mls_dormant_days` (60), `mls_max_devices` (20), `mls_max_key_packages` (200), `mls_allow_strangers` (true), `mls_claims_per_hour` (30).

**`mod_account_groups`:** `account_groups_timeout` (60 s), `account_groups_offers_per_hour` (20), `account_groups_max_invitations` (100), `account_groups_startup_check` (30 s after start).

**`mod_group_service`:** `group_service_restrict_creation` (`"local"`: only users of the parent domain; `true`: only `admins`; `false`: anyone), `group_service_max_members` (1000), `group_service_invites_per_hour` (100), `group_service_messages_per_minute` (120), `group_service_invite_days` (14), `group_service_offer_wait` (10 s), `group_service_position_interval` (3 s), `group_service_cache_size` (1000).

## Build the library

Needs a recent Rust toolchain (OpenMLS 0.10 asks for 1.94 or later, built here with 1.100.1) and the Lua development headers, for example `liblua5.4-dev`.

```sh
cd native
cargo build --release --locked
cp target/release/libxmpp_mls.so ../xmpp_mls.so
```

For another Lua version, add `--no-default-features --features lua53` (or `lua52`). Those two builds are untested.

## Cryptography

The MLS work is done by OpenMLS 0.10. Signatures and hashes come from the RustCrypto libraries it uses. The server holds only public group state and never has the keys to read a message.

These rules come from the XEP, so no library covers them. They are our own code and should be reviewed by a person:

- `native/src/cert.rs`: which fields of a device certificate are signed, and that account, device and key match.
- `native/src/lib.rs`, `inspect` and `commit`: a commit contains exactly the server's proposals. The one exception is a device replacing its own old leaf when it rejoins.
- `native/src/lib.rs`, `stage`: all devices of an account have the same identity key. Devices whose removal is pending don't count.
- `native/src/lib.rs`, `split_welcome`: each account gets only the entries for its own devices.
- `modules/mod_mls/mls_ds.lib.lua`: which device may join, and the order of commits.

## Tests

Two federated Prosody servers and clients that use OpenMLS. The tests need Python 3, and SQLite and `lua-unbound` for Prosody.

```sh
(cd tests/mlsclient && cargo build --release)
cd tests
python3 run.py --native ../xmpp_mls.so --client mlsclient/target/release/mlsclient
```

`--prosody 'command'` selects another Prosody and `--storage internal` the other storage. Give names to run single scenarios.

All 18 scenarios passed on:

- Prosody 0.12.4 with SQLite
- Prosody 0.12.4 with internal storage
- Prosody 13.0.6 with SQLite
- Prosody 13.0.6 with SQLite and nearly all MLS objects sent over HTTP
- the Docker image (Prosody 13.0 nightly build 111) on x86, with nearly all MLS objects sent over HTTP

On 64-bit ARM, the tests last ran with the version for MLS 0.0.5, and passed.

The test client was written together with the modules from the same reading of the XEPs. A misreading would therefore be in both, so the first independent client is the real test of the wire format.

### Not tested

- TLS between servers (the tests use dialback without encryption)
- fetching objects from HTTPS addresses that a client supplies
- push notifications
- removing members whose server is unreachable for 30 days
- deleting a user account, and blocking a group
- Lua 5.2 and 5.3

### Not implemented

- KeyPackages given by URL (refused)
- asking for the password again before a device is removed or the identity is reset
- ending the login of a removed device. The event `mls-device-removed` is fired so that another module can do it.
- detecting devices that keep sending unusable commits
- a gateway for ordinary MUC clients
- storing group messages once per server rather than once per account
