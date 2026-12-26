# Prosody with the modules for MLS encryption and account-based groups.
# Compiles the library for the processor that the image is built on.

FROM rust:1-slim-trixie AS build
WORKDIR /build
COPY native/ ./
RUN cargo build --release --locked

FROM prosodyim/prosody:13.0
COPY --from=build /build/target/release/libxmpp_mls.so /usr/local/lib/lua/5.4/xmpp_mls.so
COPY modules/ /usr/local/share/prosody-mls-groups/
# The image reads this variable, and /etc/prosody/modules stays free for modules of your own
ENV PROSODY_PLUGIN_PATHS=/etc/prosody/modules,/usr/local/share/prosody-mls-groups
