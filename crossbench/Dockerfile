# ---- build stage: compile the React UI ----
FROM node:24-bookworm-slim AS ui
WORKDIR /app
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY client/package.json client/
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY client ./client
RUN npm --prefix client run build

# ---- runtime ----
FROM node:24-bookworm-slim

WORKDIR /app

# network map needs: ip (ARP/interfaces), ping (sweep) and nmap (full scans)
RUN apt-get update -qq \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
COPY server/package.json server/
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund || npm install --omit=dev --ignore-scripts

COPY server ./server
COPY --from=ui /app/client/dist ./client/dist

ENV NODE_ENV=production
ENV CB_DATA_DIR=/data
ENV CB_PORT=4000
VOLUME /data
EXPOSE 4000

CMD ["node", "server/index.js"]
