# qd-auth — sidecar de autenticación e identidad e4Coin. Node + Foundry (cast).
FROM node:22-slim

# Foundry (cast) para hashing/abi-encode y anclaje de la raíz de identidad
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && curl -L https://foundry.paradigm.xyz | bash \
    && /root/.foundry/bin/foundryup
ENV PATH="/root/.foundry/bin:${PATH}"

WORKDIR /app
COPY package.json ./
COPY src ./src
RUN mkdir -p /shared

ENV QD_AUTH_PORT=8777 QD_TICKET_DIR=/shared/tickets CAST_BIN=/root/.foundry/bin/cast
EXPOSE 8777
CMD ["node", "src/server.mjs"]
