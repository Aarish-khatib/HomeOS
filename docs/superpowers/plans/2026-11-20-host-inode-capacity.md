# Host inode capacity snapshot implementation plan

**Goal:** Report root filesystem inode capacity in the existing read-only host resource snapshot.

**Architecture:** Read `Files` and `Ffree` from the already-open Linux `statfs` result in the root host helper. Add the paired fields to new reports and the existing API schema; absent fields remain valid when parsing retained history from older versions.

## Tasks

- [x] Add paired inode fields and validate them as an all-or-none consistent pair; retain compatibility with old stored snapshots.
- [x] Populate the values from Linux `statfs`, and cover live snapshot and malformed filesystem-report behavior.
- [x] Verify sampler persistence, API response, and OpenAPI schema; document that this reports inode counts only and does not forecast them.
- [x] Run focused tests, full Go suite, vet, and OpenAPI parsing. Native Ubuntu and target-host qualification remain open.
