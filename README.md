# HomeOS

HomeOS is the server-side control plane for a locally hosted home-server
platform. This repository contains Go API, authentication, catalog, job, data,
host-helper, and app-runtime source. It uses SQLite for local state and Docker
Compose as the first application runtime. Hearthside is a separate Minecraft
server-runner project. A separate client-engine directory exists in this
workspace, but it is not the HomeOS server or the requested Minecraft server
runner; the HomeOS repository ignore rules keep it out of this repository.

## Scope and safety

HomeOS is an actively developed source tree, not a claim of a production-ready
release. The owner-facing UI/UX is maintained separately. Integrations are
bounded adapters: AI actions are consent- and capability-limited, and optional
remote providers require explicit configuration. Oracle free-tier hosting is
not a qualified automatic offload path. Never assume that an item in the
research catalog is installed, security-reviewed, or safe to run.

Before deploying a release, follow the security, recovery, operations, and
Minecraft procedures in `docs/`. A passing source test suite does not qualify a
native host, package signature, live home network, world migration, or gameplay.

## Development

Use the Go version and toolchain declared in `go.mod`. From this directory on a
Linux host or WSL:

```sh
go test ./...
go vet ./...
go build ./...
```

The GitHub Actions workflow runs `go vet` and the complete Go test suite. It
does not install HomeOS or run a live server.

## Useful references

- `docs/SECURITY.md` — security boundaries and threat assumptions.
- `docs/RECOVERY.md` — data recovery and operator recovery paths.
- `docs/OPERATIONS.md` — host operation and lifecycle.
- `docs/MINECRAFT.md` — HomeOS Minecraft server placement boundary.
- `docs/ASSISTANT.md` — assistant scope and consent rules.
- `docs/UI-UX-HANDOFF-PROMPT.md` — owner-facing UI/UX handoff.

No license is declared for this project yet. Choose one before publishing it as
an open-source repository; do not copy another project's license by default.
