# HomeOS Local Support Bundle Implementation Plan

> **For agentic workers:** Implement this plan task by task with review checkpoints.

**Goal:** Add a root-only command that previews a bounded, redacted HomeOS diagnostic report and then writes only its age-encrypted form.

**Architecture:** Fixed collectors produce typed records in `internal/supportbundle`; a strict CLI orchestrates local collection, full terminal preview, explicit confirmation and encrypted publication. No API route or arbitrary data source is introduced.

**Tech Stack:** Go, systemd/journalctl, Docker Compose CLI, age, Linux no-follow directory/file operations.

## Global constraints

- Collect only fixed HomeOS units and HomeOS-labeled container state.
- Do not read database rows, app volume contents, app configs, arbitrary files, secrets, user homes, full host package inventory, or application logs.
- Limit the journal window to 24 hours, 500 records and 1 MiB; limit containers to 256 and canonical JSON to 8 MiB.
- Require root, TTY stdin/stdout, root-owned mode-0600 recipient file, root-owned mode-0700 output directory, and a new absolute `.json.age` output path.
- Preview the complete canonical plaintext in the terminal; require exact random confirmation; encrypt those same in-memory bytes; never write plaintext to disk.
- Fail generically without exposing raw collector stderr, paths or values; no unattended/plaintext/overwrite mode.

## Tasks

1. Add typed report model, fixed collector interfaces, redaction/sanitization, record limits and canonical JSON tests.
2. Implement bounded Linux collectors for fixed OS/package/systemd/Docker/journal fields and strict parsing of each command's output.
3. Implement safe age recipient parsing, interactive preview/confirmation flow and atomic no-overwrite encrypted publication.
4. Add CLI, operator documentation and Debian packaging. Test that the preview bytes exactly equal decrypted output and that all failure paths preserve existing files and remove staging.
5. Run focused/full Go tests, vet, OpenAPI parse, package builds, metadata/doc/unit verification, and safe WSL package qualification; record native-host and real-operator review gates.

## Completion evidence

The feature is complete only when the preview/export equality test, privacy exclusion tests, encryption and filesystem failure matrix, full Go suite/vet, matched package checks and WSL install evidence pass.
