FROM node:24-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client iputils-ping ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json config.example.json ./
COPY src ./src
COPY public ./public

ENV NODE_ENV=production \
    SENTINEL_BIND=0.0.0.0 \
    SENTINEL_PORT=8080 \
    SENTINEL_DATABASE=/data/sentinel.sqlite \
    SENTINEL_PASSWORD_FILE=/run/ssh/web_password

EXPOSE 8080
USER node
CMD ["node", "src/main.js"]
