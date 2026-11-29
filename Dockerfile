FROM node:24-bookworm-slim

# Use the unprivileged ICMP socket granted by ping_group_range at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client iputils-ping ca-certificates libcap2-bin bind9-dnsutils \
    && ping_bin="$(command -v ping)" \
    && if [ -n "$(getcap "$ping_bin")" ]; then setcap -r "$ping_bin"; fi \
    && chmod u-s "$ping_bin" \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 99 --gid 100 --create-home --home-dir /home/sentinel sentinel
WORKDIR /app
COPY package.json VERSION config.example.json ./
COPY src ./src
COPY public ./public

ENV NODE_ENV=production \
    SENTINEL_BIND=0.0.0.0 \
    SENTINEL_PORT=8080 \
    SENTINEL_DATABASE=/data/sentinel.sqlite \
    SENTINEL_CONFIG=/data/config.json \
    SENTINEL_SECRETS_DIR=/run/ssh

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=4s --start-period=10s --retries=3 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:8080/healthz',{signal:AbortSignal.timeout(2500)}).then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]
USER 99:100
CMD ["node", "src/main.js"]
