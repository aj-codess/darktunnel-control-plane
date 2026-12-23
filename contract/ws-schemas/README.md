# ws-schemas

JSON Schema 2020-12 for the `dt.terminal.v1` WebSocket protocol, grant/enrollment JWT claims, and control events.
Semantics are in `../CONTRACT.md` (§3.7, §4, §5).

## Binary framing

One WebSocket = one terminal session. Frames:

| frame  | layout                                   | direction |
|--------|------------------------------------------|-----------|
| text   | UTF-8 JSON, `{"v":1,"type":...}`, <= 8 KiB, validated by `client-messages` / `host-messages` | both |
| binary | `[0x01][raw input bytes]`, payload <= 65536 | client -> host (input) |
| binary | `[0x02][raw output bytes]`                | host -> client (output) |

Rules: first client message MUST be `terminal.attach` within 10 s. Unknown binary kinds, empty binary
frames, or binary frames before attach are protocol errors (`invalid_message`, fatal, close 4400).
After `terminal.ready` the host sends buffered replay as 0x02 frames (total == `replay.bytes`), then live output.
Output is bytes (feed to xterm.js as Uint8Array), never HTML.
Claims schemas (`grant-claims`, `enroll-claims`) validate the decoded JWT payload only; signature, typ,
alg, aud/exp/nbf and the `exp - iat` rules are checked in code (see `../vectors`).

## Fixtures
`fixtures/<schema>.json` = `{ "valid": [...], "invalid": [...] }`. Run `node run-fixtures.mjs` (needs `ajv` and `ajv-formats`; see `../README.md`).
