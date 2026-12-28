# Prosody with the modules for MLS encryption, spaces and mail.
# Fetches everything from GitHub, so this file is all you need.

FROM rust:1-slim-trixie AS build
ADD https://github.com/NoelGisler/prosody-mls-groups.git#main /src
WORKDIR /src/native
RUN cargo build --release --locked
WORKDIR /src/native-mail
RUN cargo build --release --locked

FROM prosodyim/prosody:13.0
COPY --from=build /src/native/target/release/libxmpp_mls.so /usr/local/lib/lua/5.4/xmpp_mls.so
COPY --from=build /src/native-mail/target/release/libxmpp_mail.so /usr/local/lib/lua/5.4/xmpp_mail.so
COPY --from=build /src/modules/ /usr/local/share/prosody-mls-groups/
# /etc/prosody/modules stays free for modules of your own
ENV PROSODY_PLUGIN_PATHS=/etc/prosody/modules,/usr/local/share/prosody-mls-groups
