# LightHouse frontend

Vue 3 single-page app (Vite, `<script setup>` SFCs, vue-router) for the LightHouse Go backend in the parent directory.

## Development

Requires Node 22.12+ and pnpm 10 (`corepack enable`).

```sh
pnpm install --frozen-lockfile
pnpm dev        # Vite dev server; proxies /api, /auth and /ws to the backend
pnpm build      # production bundle in dist/
pnpm test       # unit tests (node --test, no DOM needed)
```

The dev server proxies to `http://127.0.0.1:8000`. Point it at another backend with
`LIGHTHOUSE_API_TARGET=http://host:port pnpm dev`.

## Browser tests

`tests/e2e` holds Playwright specs that run against a live hub and a standalone instance started from
`../tests/integration/compose.yaml`:

```sh
LIGHTHOUSE_INTEGRATION=1 pnpm exec playwright install chromium
LIGHTHOUSE_INTEGRATION=1 pnpm test:e2e
```

## Layout

- `src/components/` shared components (layout, tables, admin panels, modals). `components/ui/` holds the
  app-wide toast host, confirm dialog and the keyboard/focus helper for modals.
- `src/views/` routed pages, `src/features/` self-contained feature modules, `src/utils/` API client, session and
  formatting helpers.
