# FogShield monitoring dashboard (Angular)

Read-only browser client of the FogShield fog nodes: the browser queries each
node's API directly (GET only). Full documentation: [../docs/frontend.md](../docs/frontend.md).

```bash
npm ci          # exact versions (package-lock.json)
npm start       # http://127.0.0.1:4200 (localhost only)
npm test        # unit tests (Vitest, synthetic data)
npm run build   # production build in dist/frontend/browser/
```

Every node must allow the dashboard's origin (`API_CORS_ORIGINS=http://127.0.0.1:4200`)
and the browser must run on a fog node (nodes identify callers by WireGuard address).
