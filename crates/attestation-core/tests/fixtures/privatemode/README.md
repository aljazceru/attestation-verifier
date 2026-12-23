# Privatemode SDK-era fixtures

Captured 2026-09-18 ~07:40Z (`capture-2`) with the fetch-intercept harness
from `docs/privatemode-sdk-protocol.md`, SDK `privatemode-ai@1.56.0`.

| File | Wire leg | Notes |
|---|---|---|
| `manifest.json` | GET `cdn.confidential.cloud/privatemode/v2/manifest.json` | 6 360 B; byte-exact equal to `manifests[-1]` inside `attest-response.json` |
| `attest-request.json` | POST `/privatemode/v1/attest` | `{"Nonce": <b64, 32 B>}` — the nonce whose hash-chain sits in `report_data` |
| `attest-response.json` | POST `/privatemode/v1/attest` | `{"AttestationDoc": <b64>}`; decodes to an `AttestationResponse`, version `v1.24.0` (sevsnp.Attestation protobuf + manifests + policies + root_ca + mesh_ca) |
| `secret-request.json` | POST `/privatemode/v1/secret` | `{"PublicKey": <b64>}` — client ephemeral key blob |
| `secret-response.json` | POST `/privatemode/v1/secret` | `{EncapsulatedKey, Signature, MeshCert}` — `Signature` verifies over `clientPublicKey ‖ EncapsulatedKey` under `MeshCert`, which chains to `mesh_ca` |
| `models.json` | GET `/v1/models` | served model list (15 models at capture time) |

## Sensitivity review

- No `Authorization`/`privatemode-secret-id` values in any file (auth lives
  in headers, which are not persisted).
- No `ExportedSecret.data` anywhere — the derived secret is never written.
- `secret-request`/`secret-response` contain handshake ciphertext
  (`EncapsulatedKey`, decryptable only by the discarded ephemeral private
  key) and a client **public** key blob. No secrecy value; retained so the
  channel-binding signature test can run against real data.
- Runtime evidence persistence still records these bodies as sha256 +
  parsed fields per `docs/privatemode-sdk-protocol.md` §6; the relaxed
  handling here is fixture-only.
