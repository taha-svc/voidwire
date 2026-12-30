# voidwire daemon image.
# The server only makes outbound connections to the relay; it exposes no ports.
# State (SQLite, server key) lives in /data -> mount a volume there.
FROM node:26-alpine AS build
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY src ./src
RUN pnpm build && pnpm prune --prod

FROM node:26-alpine
ENV NODE_ENV=production \
    VOIDWIRE_HOME=/data
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json LICENSE NOTICE ./
VOLUME /data
# Expose a local app: "voidwire serve --port <target> --name web --link", with the
# relay from -e VOIDWIRE_RELAY=wss://relay.example.com (or --relay). There is no
# default relay, and Paseo's public relay is refused here (no terminal); run your
# own with deploy/relay/. Use --network host (Linux) so 127.0.0.1 targets are
# reachable, or point --host at a private address (10/172.16-31/192.168).
ENTRYPOINT ["node", "dist/cli/voidwire.js"]
CMD ["--help"]
