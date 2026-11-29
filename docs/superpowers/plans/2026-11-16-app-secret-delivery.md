# App Secret Delivery Implementation Plan

1. Add a small root-only secret store with fixed root and app/name path derivation, safe directory/file validation, bounded value validation, atomic write/delete, and status-only lookup.
2. Extend hostrpc with one typed `write-secret` operation, strict validation/dispatch, an interface implemented by the fixed secret store, and client support that never logs payload bytes.
3. Configure the host helper secret directory and systemd/package ownership, permissions, and write access. Remove no existing sandbox restrictions.
4. Add metadata-only store methods for presence and register API routes: GET list, PUT set, DELETE unset. Resolve declarations from the installed manifest; enforce Admin proof/CSRF, audit-before-helper, and response allowlists.
5. Extend generated Compose with declared file secrets only; validate safely and add fixed recreation of only affected services after a mutation. Handle unset values with a redacted error and document repair behavior.
6. Add API/helper/runtime and security boundary tests, update OpenAPI, SECURITY/OPERATIONS docs, CHECKLIST and PLAN.
7. Run Go tests and vet, parse OpenAPI, build Linux amd64/arm64 packages and inspect metadata if available. Report mock-only limits clearly.

