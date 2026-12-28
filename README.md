# MLS encryption, spaces, group chats and mail for Prosody

Server side of the draft XEPs *MLS End-to-End Encryption* (`urn:xmpp:mls:0`, 0.0.9), *Account-Based Group Chat* (`urn:xmpp:groups:1`, 0.0.8) and *Group Calls* (`urn:xmpp:group-calls:1`, 0.0.3).

A space has members, roles and rules, and one or more channels. Open channels are for all members, private channels for some of them. A plain group chat is a space with one channel.

| Module | Where it is loaded | What it does |
|---|---|---|
| `mod_mls` | user host | devices, linking, recovery data, KeyPackages, encrypted one-on-one chats |
| `mod_account_groups` | user host | list of spaces and channels, invitations, delivery to all devices, archive, gap filling |
| `mod_group_service` | component | hosts spaces: members, roles, channels, bans and posting blocks, message logs, moderation, MLS state |
| `mod_group_calls` | component, optional | audio and video calls in channels, needs a LiveKit server |
| `xmpp_mls.so` | loaded by the modules | lets Prosody call OpenMLS |

`mod_group_service` also uses a file from `mod_mls`, so keep both folders in the module path even on a server that only hosts groups.

**Mail:** the branch `mail-topics` also contains three modules for the draft XEPs *Mail Topics* and *Mail History*. They are described in [MAIL.md](MAIL.md) and can be left out. **The way these drafts combine cryptography has not been reviewed by a cryptographer**, so don't use it for anything confidential yet.

Clients have to follow the same versions of these documents. This is a first version, tested only with a test client. Try it on a test server before a real one, and see "Not tested" and "Not implemented" below.

## Moving from the version without spaces

The branch `main` contains spaces since 28 December 2026. To stay on the earlier version, use `#eb040ef592786712103b8401ac404240bde54b0f` instead of `#main` in the `Dockerfile`.

This version is not compatible with the earlier one (`urn:xmpp:groups:0`), and there is no conversion. Clients need the new version too. Existing groups have to be created again. One-on-one chats, devices and keys stay as they are. The data of the old groups remains in Prosody's storage, but is not used any more.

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

Needs Prosody 0.12 or 13 and `mod_mam`. SQL storage is advisable, because Prosody's internal storage keeps at most 10,000 archived items per account, space or private channel.

1. Copy the folders `mod_mls`, `mod_account_groups` and `mod_group_service` in `modules/` to a directory such as `/etc/prosody/modules`.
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

Each private channel has an MLS group of its own, so some changes take longer in a space with many of them. Measured with 0.12.4 and SQLite in a space of three accounts with 100 private channels: about 2 s to remove a member who was in all of them, during which Prosody does nothing else, and about 2 s until a new device was proposed in all of them. A space with 1,000 members was not measured.

## Group calls

Calls need [LiveKit](https://docs.livekit.io/transport/self-hosting/), a media server that you run next to Prosody. It forwards audio and video, which the clients encrypt, so it can't listen in. Prosody only decides who may connect. Without `mod_group_calls`, everything else works as before.

1. Choose a name for the API key and create a secret, for example with `openssl rand -hex 32`.
2. Create `livekit.yaml`:

```yaml
port: 7880
rtc:
  tcp_port: 7881
  udp_port: 7882
  use_external_ip: true
keys:
  prosody: PUT-THE-SECRET-HERE
token_revocation:
  enabled: true   # so that removed members can't connect again
```

3. Add LiveKit to your `compose.yaml`:

```yaml
  livekit:
    image: livekit/livekit-server:v1.14.1
    command: --config /etc/livekit.yaml
    restart: unless-stopped
    ports: ["7881:7881", "7882:7882/udp"]
    volumes: ["./livekit.yaml:/etc/livekit.yaml:ro"]
```

4. Open TCP port 7881 and UDP port 7882 in the firewall. Let your reverse proxy forward `https://livekit.example.org`, including WebSocket connections, to port 7880 of the container.
5. In Prosody's configuration, enable the module on the component, not on the `VirtualHost`:

```lua
Component "groups.example.org" "group_service"
    name = "Groups"
    http_external_url = "https://groups.example.org:5281/"
    modules_enabled = { "group_calls" }
    group_calls_livekit_url = "wss://livekit.example.org"      -- for the clients
    group_calls_livekit_api_url = "http://livekit:7880"        -- for Prosody, inside the Docker network
    group_calls_livekit_key = "prosody"
    group_calls_livekit_secret = "PUT-THE-SECRET-HERE"
```

The environment variables of the Docker image can't enable a module on this component. If you use them, take the component out of `PROSODY_COMPONENTS` and put the block above into a file in `/etc/prosody/conf.d/`.

The disco#info of `groups.example.org` then contains `urn:xmpp:group-calls:1`. Users on networks that block these ports need [TURN over TLS](https://docs.livekit.io/transport/self-hosting/deployment/), which LiveKit includes but which is not set up here. `token_revocation` needs LiveKit 1.14 or later. Without it, a removed member with a modified client could reconnect for about ten minutes, but would only receive encrypted media.

## Options

Defaults are in brackets.

**`mod_mls` and `mod_group_service`:** `mls_native_library` (otherwise `require "xmpp_mls"`), `mls_inline_limit` (65536 bytes; larger objects go over HTTP), `mls_max_blob_size` (4 MiB), `mls_blob_lifetime_days` (30), `mls_commit_retention_days` (90), `mls_external_commits_per_hour` (6), `mls_iq_timeout` (30 s).

**`mod_mls`:** `mls_dormant_days` (60), `mls_max_devices` (20), `mls_max_key_packages` (200), `mls_allow_strangers` (true), `mls_claims_per_hour` (30 per requesting account), `mls_space_claims_per_hour` (300 for a space that the user is in, because it claims once for each private channel).

**`mod_account_groups`:** `account_groups_timeout` (60 s), `account_groups_offers_per_hour` (20), `account_groups_max_invitations` (100), `account_groups_startup_check` (30 s after start).

**`mod_group_service`:** `group_service_restrict_creation` (`"local"`: only users of the parent domain; `true`: only `admins`; `false`: anyone), `group_service_max_members` (1000), `group_service_max_channels` (200), `group_service_invites_per_hour` (100), `group_service_messages_per_minute` (120), `group_service_invite_days` (14), `group_service_offer_wait` (10 s), `group_service_position_interval` (3 s), `group_service_cache_size` (1000).

**`mod_group_calls`:** the four `group_calls_livekit_…` options above, `group_calls_max_participants` (50), `group_calls_lease` (60 s; a participant that isn't heard from for this long is dropped), `group_calls_starts_per_hour` (20 per account).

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
- `modules/mod_group_calls/mod_group_calls.lua`: who gets access to the media of a call, and who loses it. The media keys are derived in the clients only.

## Tests

Two federated Prosody servers and clients that use OpenMLS. The tests need Python 3, and SQLite and `lua-unbound` for Prosody.

```sh
(cd tests/mlsclient && cargo build --release)
cd tests
python3 run.py --native ../xmpp_mls.so --client mlsclient/target/release/mlsclient
```

The scenario `calls_media` sends real audio through LiveKit. It needs the Python packages `livekit` and `numpy` and the option `--livekit /path/to/livekit-server`, and is skipped otherwise. The other call scenarios use a stand-in for LiveKit's API.

`--prosody 'command'` selects another Prosody and `--storage internal` the other storage. Give names to run single scenarios.

Results on x86 with this version (30 scenarios, of which only `calls_media` needs LiveKit):

- Prosody 0.12.4 with SQLite: all 30, with LiveKit 1.14.1
- Prosody 0.12.4 with internal storage: the 29 without LiveKit
- Prosody 13.0.9, built from source, with SQLite, and with internal storage: the 29 without LiveKit
- with nearly all MLS objects sent over HTTP (`mls_inline_limit = 200`), on 0.12.4 with SQLite and on 13.0.9 with internal storage: the 29 without LiveKit

The Docker image last passed with the version before spaces, and 64-bit ARM with the one for MLS 0.0.5.

The test client was written together with the modules from the same reading of the XEPs. A misreading would therefore be in both, so the first independent client is the real test of the wire format.

### Not tested

- in this version: the chat scenarios in the Docker image, and 64-bit ARM
- spaces with hundreds of members
- TLS between servers (the tests use dialback without encryption)
- fetching objects from HTTPS addresses that a client supplies
- push notifications
- removing members whose server is unreachable for 30 days
- deleting a user account, and blocking a space
- video, screen sharing, and call clients other than LiveKit's Python library
- LiveKit behind a reverse proxy or a firewall, and calls with many participants
- Lua 5.2 and 5.3

### Not implemented

- KeyPackages given by URL (refused)
- asking for the password again before a device is removed or the identity is reset
- ending the login of a removed device. The event `mls-device-removed` is fired so that another module can do it.
- detecting devices that keep sending unusable commits
- a gateway for ordinary MUC clients
- storing messages of spaces once per server rather than once per account
- repeating the notice that a whole space was deleted. It is sent once; an account server that misses it finds out with its daily check.
- an index for the archive of single channels. A query for one channel reads through the messages of the whole space, which can take a while if the channel is quiet and the others are not.
