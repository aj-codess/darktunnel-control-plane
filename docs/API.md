# API

The API is defined by `openapi/openapi.yaml` (identical to `contract/openapi.yaml`, enforced by `tests/contract.test.ts`) and served at `GET /api/v1/openapi.yaml`.
Human explanation of semantics: `contract/CONTRACT.md`. Deviations/decisions: `CONTRACT_NOTES.md`.

* Errors: `{"error":{"code","message","request_id","details?"}}`; `X-Request-Id` on every response.
* Browser auth: HttpOnly cookies `dt_access` (15 min), `dt_refresh` (rotating), readable `dt_csrf`; send it back as `X-CSRF-Token`. Sensitive operations need `POST /auth/reauth` first (5 min freshness).
* Host auth: Ed25519 signed requests (`X-DT-*` headers, CONTRACT §3.2); verified against `contract/vectors/request_signature.json` in tests.
* Client types: generate from the OpenAPI file, e.g. `npx openapi-typescript openapi/openapi.yaml -o schema.d.ts`.
