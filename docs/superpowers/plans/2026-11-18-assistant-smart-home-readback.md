# Assistant Smart-Home Readback Plan

**Goal:** Report Home Assistant's allowlisted readback result after one direct or assistant-requested on/off service call.

**Architecture:** Keep the one-shot control operation. After acceptance, perform one `ReadState` request if the same enrolled owner/device still has smart-home Read permission and the entity is read-allowlisted. Both the direct module endpoint and assistant turn return the same typed verification category and audit verification metadata without the state value.

## Tasks

- [x] Add bounded readback helper and typed `verification` field for direct and assistant smart-home action results.
- [x] Test direct API and assistant confirmation, mismatch, unavailable/read error, device revocation before readback, audit failure, and no repeat POST. The helper uses a strict five-second read deadline.
- [x] Add verification audit behavior and audit-failure coverage.
- [x] Update OpenAPI and operator/security documentation to distinguish HA acceptance, HA-reported state, and physical certainty.
- [x] Run focused/full Go tests and vet, parse OpenAPI 3.1, build matching amd64/arm64 `.107` packages, verify checksums/metadata/embedded docs/systemd units, and upgrade `.106` to `.107` in Ubuntu 22.04/24.04 WSL with clean dpkg state and services inactive. Direct API action verification was added to the same contract and release.
