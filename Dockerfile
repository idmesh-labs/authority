# syntax=docker/dockerfile:1
#
# Pinned V release. Check https://github.com/vlang/v/tags for the current tag.
ARG V_VERSION=weekly.2026.50

FROM debian:bookworm-slim AS build
ARG V_VERSION
RUN apt-get update \
 && apt-get install -y --no-install-recommends git make gcc libc6-dev libsqlite3-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch "${V_VERSION}" https://github.com/vlang/v /opt/v \
 && cd /opt/v && make
WORKDIR /src
COPY . .
# VJOBS=1 keeps memory bounded on small build hosts.
RUN VJOBS=1 /opt/v/v -prod -o /out/idmeshd cmd/idmeshd \
 && VJOBS=1 /opt/v/v -prod -o /out/idmeshctl cmd/idmeshctl

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libsqlite3-0 tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin idmesh \
 && mkdir -p /data && chown -R idmesh:idmesh /data
COPY --from=build /out/idmeshd /usr/local/bin/idmeshd
COPY --from=build /out/idmeshctl /usr/local/bin/idmeshctl
USER idmesh
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=5 \
  CMD ["idmeshctl", "health", "--url", "http://127.0.0.1:8080"]
ENTRYPOINT ["idmeshd"]
CMD ["--config", "/data/config.toml"]
