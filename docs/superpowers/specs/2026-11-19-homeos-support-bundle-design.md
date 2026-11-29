# HomeOS Local Support Bundle

## Goal

Give an owner a local, review-before-export diagnostic bundle that helps investigate HomeOS service and app-runtime failures without collecting database contents, app volumes, arbitrary host logs, or credentials.

## Scope and trust boundary

- Add a root-only `homeos-support` command. It runs interactively on a local terminal and refuses redirected stdin/stdout so the preview cannot be silently skipped or captured by a pipeline.
- Capture only fixed OS identity/version fields, HomeOS package version, fixed HomeOS unit states, Docker/Compose versions, bounded HomeOS-labeled container states, and recent journal entries for the fixed HomeOS units.
- Do not read the HomeOS database, app volumes/configuration, arbitrary files, app logs, user home directories, environment files, or command arguments. Do not collect hostnames, IP/MAC addresses, disk serials, full package inventories, images, or Docker inspect output.
- Journal collection uses fixed `journalctl` arguments for a 24-hour window and at most 500 records/1 MiB. Container inventory is limited to 256 entries and contains only app ID, service name, state and health. The canonical JSON bundle is capped at 8 MiB.
- Parse journal JSON into timestamp, fixed unit, priority and message. Apply credential redaction, then replace email addresses, IP addresses, MAC addresses, absolute paths and hostnames with fixed markers. Bound each field and reject invalid UTF-8. Redaction remains best-effort.
- Print the complete canonical, redacted bundle to the local terminal before export. Display a fresh random confirmation phrase and require its exact entry. The encrypted output uses the same in-memory bytes shown in preview, so the exported payload cannot diverge from what the user reviewed.
- Encrypt with age recipients from a root-owned mode-0600 file. Publish one `.json.age` file into an absolute root-owned mode-0700 directory with mode 0600, fsync and no-overwrite semantics. Never write plaintext to disk.
- No API route, upload, network destination, unattended mode, arbitrary unit/path selector, plaintext output, or overwrite flag is added.

## Data flow

1. Validate root identity, terminal streams, recipient file and output destination before collecting data.
2. Run only fixed local collectors with bounded output and timeouts. Collector failures become fixed status markers; raw stderr is never returned or included.
3. Normalize and redact the selected fields, sort container rows, build canonical JSON, and enforce all size/record limits.
4. Print the exact JSON preview and confirmation phrase. Abort without creating the output if the phrase is absent or incorrect.
5. Encrypt the already-reviewed bytes with age, publish atomically without overwriting, and report only the output basename and ciphertext size.

## Failure behavior

Any invalid path, unsafe ownership/mode, non-terminal invocation, oversized or malformed collector output, recipient error, encryption error, sync error, output collision or confirmation mismatch aborts without publishing a partial bundle. Raw collector errors, stderr, paths, and secret values are not printed. Failed staging files are removed.

## Verification

Use injected collectors and terminal streams for deterministic tests. Cover exact field allowlists, fixed unit and Docker filters, size/count/time limits, redaction and preview equality, root/TTY/path/recipient checks, confirmation rejection, encryption, no-overwrite, sync failures and plaintext cleanup. Build amd64/arm64 packages, compare packaged docs, verify systemd units, and upgrade WSL with services inactive and the metadata database unchanged. Native Ubuntu and review by an actual operator remain separate gates.

## Status

Selected under the user's standing authorization for non-UI/UX HomeOS engineering. The preview is mandatory because credential redaction is best-effort; export is encrypted and remains local for the owner to share deliberately.
