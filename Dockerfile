FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/pinfence" \
      org.opencontainers.image.title="PinFence MCP Server" \
      org.opencontainers.image.description="Local MCP tool-poisoning scanner, stealth-Unicode decoder & cryptographic mcp.lock.json verifier." \
      org.opencontainers.image.url="https://ngrey9.github.io/pinfence/" \
      org.opencontainers.image.source="https://github.com/NGrey9/pinfence" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json tsconfig.json server.json ./
COPY src ./src
COPY profiles ./profiles
COPY fixtures ./fixtures

RUN addgroup -S pinfence && adduser -S pinfence -G pinfence \
  && chown -R pinfence:pinfence /app

USER pinfence
ENV NODE_ENV=production

CMD ["node", "src/mcp-server.ts"]
