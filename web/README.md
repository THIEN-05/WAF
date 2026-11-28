# WAF Dashboard

Next.js App Router frontend. Set `CP_API_URL` on the server (default `http://127.0.0.1:8080`) to proxy `/v1/*` to the Control Plane. The server route forwards the HttpOnly cookies and attaches the HttpOnly CSRF cookie value as `X-CSRF-Token`; the browser never reads the refresh or CSRF cookie. The access JWT lives in a module-scoped in-memory session and is not persisted in browser storage.

## Local checks

```sh
npm ci
npm run generate:api
npm run lint
npm run typecheck
npm run build
npm run test:e2e
npm audit
```

`test:e2e` builds and tests the production server so the strict nonce CSP is tested without weakening it for Next development mode. Playwright uses mocked CP responses; it verifies UI contract and XSS-safe rendering, not real CP services.

Current CP routes support auth, site create/domain/origin, site list, memberships/API keys, entitlement, and analytics. Rule CRUD/validate, rollout status, Under Attack, billing/checkout, alerts, audit log, DNS verification polling, and detailed security-event log endpoints are not yet exposed by the CP API. Their dashboard panels identify these as unavailable and do not claim unsaved changes succeeded.
