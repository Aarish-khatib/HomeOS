# Host inode capacity snapshot design

## Goal

Expose the Linux root filesystem's inode total and available inode count alongside existing host resource snapshots. This is a read-only, one-shot metric for an exhaustion mode that byte-only disk reporting cannot show.

## Contract

- Extend new `HostResources` reports with `rootInodesTotal` and `rootInodesAvailable` integer fields. The parser accepts legacy payloads where both fields are absent.
- The privileged host helper obtains counts from `statfs(2)` for `/`; it does not scan files, enumerate volumes, or change host state.
- Treat `0/0` as unsupported/no meaningful fixed inode pool. Otherwise total must be positive and available must not exceed total. Always serialize both values together, including a valid zero available count when the filesystem has no free inodes.
- Keep fields optional when parsing retained snapshots so historical JSON rows remain valid. New Linux snapshots always include the pair.
- Return the counts through the existing Admin-only `GET /api/v1/system/resources` endpoint and resource history as part of the fixed host snapshot schema.
- Do not claim to forecast inode exhaustion. The existing byte forecast remains byte-only; named-volume capacity and inode trends are still unimplemented.

## Privacy and failure behavior

- Counts contain no path details beyond the already fixed root-filesystem measurement and reveal no filenames or mount enumeration.
- Any invalid pair, impossible available count, or malformed host report fails closed through the existing bounded host-resource error.
- Linux `statfs` failure makes the snapshot unavailable rather than returning an invented zero.
- No repository schema migration is needed; resource sample payloads are validated JSON and older samples simply omit the new keys.

## Verification

- Parser tests cover valid, absent, half-present, zero-total, and available-greater-than-total values, while preserving old payload compatibility.
- Linux helper tests verify nonzero root inode counts on the current filesystem when supported and preserve cancellation/error behavior.
- API and sampler tests confirm fields survive parsing and retention.
- Update OpenAPI 3.1 and operator docs, then run focused tests, full Go suite, vet, and OpenAPI parsing. Native Ubuntu and target-device checks remain open.
