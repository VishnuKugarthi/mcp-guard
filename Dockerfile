# syntax=docker/dockerfile:1

FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

FROM node:22-alpine AS runtime
LABEL org.opencontainers.image.title="mcp-guard" \
      org.opencontainers.image.description="Zero-config security proxy, tool-pinning engine, bidirectional scanner, and evaluation CLI for MCP servers." \
      org.opencontainers.image.vendor="mcp-guard" \
      org.opencontainers.image.url="https://github.com/<your-username>/mcp-guard" \
      org.opencontainers.image.source="https://github.com/<your-username>/mcp-guard"

WORKDIR /app
ENV NODE_ENV=production

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=builder /app/dist ./dist
COPY policy.example.yaml ./policy.example.yaml
COPY evals ./evals
COPY examples ./examples

RUN chown -R node:node /app
USER node

EXPOSE 8787
ENTRYPOINT ["node", "dist/cli.js"]
