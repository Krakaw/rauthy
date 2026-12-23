FROM rust:1.97-slim-bookworm AS builder
WORKDIR /usr/src/rauthy
COPY . .
# --locked so the image is built from the dependency versions that were tested, rather than
# whatever has been published since.
RUN cargo build --release --locked

FROM debian:bookworm-slim
# curl is here for the healthcheck below and in docker-compose.yml.
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Not root. Rauthy runs whatever `rauthy cmd` was given on every successful auth, so the account
# it runs as is the blast radius of a mistake in that command or of anyone who can register one.
# The home directory is the state directory: the database lives there, rauthy writes it 0600, and a
# named volume mounted over it inherits this ownership as long as the volume starts out empty.
RUN useradd --system --create-home --home-dir /var/lib/rauthy --shell /usr/sbin/nologin rauthy

COPY --from=builder /usr/src/rauthy/target/release/rauthy /usr/local/bin/rauthy

USER rauthy
WORKDIR /var/lib/rauthy
# DB_FILE is left unset so the database goes beside AUTH_FILE. Setting it here would put the
# database outside the volume of anyone who mounts their AUTH_FILE somewhere else.
ENV AUTH_FILE=/var/lib/rauthy/auth.json
EXPOSE 3031 3032
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD curl -f http://localhost:3031/status || exit 1
CMD ["rauthy"]
