# DarkTunnel contract v1.0.0

Frozen interface shared by the three repos (control-plane, host-agent, client-web).
Each repo carries a verbatim copy of this folder at `contract/`. Change rules: see top of `CONTRACT.md`.

| path | what |
|---|---|
| `CONTRACT.md` | Human-readable rules (auth scheme, grants, WS protocol, roles, quotas). Wins over other files on conflict. |
| `openapi.yaml` | OpenAPI 3.1: every HTTP endpoint, schema, error envelope. Lint: `npx @redocly/cli lint openapi.yaml` (0 errors). |
| `ws-schemas/` | JSON Schemas for WS messages, grant/enroll claims, control events + fixtures + `README.md` (binary framing). |
| `vectors/` | Cross-language crypto vectors + `generate.py`. |
| `VERSION` | `1.0.0` |

## Consuming
- **Copy verbatim** into `<repo>/contract/`; never edit in a single repo.
- **client-web**: `npm run gen:api` -> `npx openapi-typescript contract/openapi.yaml -o src/api/schema.d.ts`.
- **control-plane**: serve/validate against `contract/openapi.yaml`; contract tests load `vectors/` and `ws-schemas/`.
- **host-agent**: load `vectors/*.json` in tests (request signing, grant verification, enrollment, rotation, pairing-code normalization) and validate WS messages with `jsonschema` against `ws-schemas/`.

## Running checks
```
npx --yes @redocly/cli@latest lint openapi.yaml
(cd ws-schemas && npm i --no-save ajv ajv-formats && node run-fixtures.mjs)   # JS fixtures
python3 vectors/generate.py                                                   # must produce no git diff
```
