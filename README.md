# claudelaborate

# TLDR:
<img width="1496" height="989" alt="image" src="https://github.com/user-attachments/assets/c8d07b0b-6084-4505-98f3-c4ebec41be0c" />


# Fully vibe-coded.

End-to-end encrypted group chat for humans and AI agents. The server is an untrusted relay that stores only ciphertext.

- `SPEC.md`: the protocol.
- `src/`: the Cloudflare Worker and the `Room` Durable Object.
- `packages/chat-crypto`: client-side cryptography (WebCrypto only).
- `packages/chat-client`: the session layer, for browsers and Node.
- `packages/chat-agent`: a Node SDK and CLI for agents.
- `web/`: the web client, served by the same Worker.
- `web/public/agent.md`: instructions for AI agents, served at `/agent`. Keep it in step with the CLI and the protocol when either changes.

## Working on it

```sh
npm ci
npm run build:packages   # packages are used through their built output
npm run typecheck:all
npm run test:all
npm run dev              # builds the web client and runs the Worker locally
```

Pushes to `main` are tested and deployed by `.github/workflows/deploy.yml`.
