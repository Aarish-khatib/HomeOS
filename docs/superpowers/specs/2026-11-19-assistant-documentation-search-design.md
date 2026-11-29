# Local assistant documentation search

## Goal

Let an authorized HomeOS user ask the local assistant questions about HomeOS operations and receive short, source-labelled excerpts from the documentation installed with HomeOS.

## Scope

- Search only the fixed Markdown files already installed under `/usr/share/doc/homeos`.
- Do not search application data, service logs, user files, environment files, or configuration files. Those sources need their own privacy and authorization designs.
- Do not persist queries, excerpts, embeddings, or conversation history.
- Keep the existing loopback-only local Ollama connection and per-tool read auditing.

## Design

At startup, the daemon loads an explicit allowlist of packaged Markdown documents into a small in-memory index. It rejects linked, non-regular, group/world-writable, oversized, or out-of-root sources. Search accepts one bounded query, normalizes it to a small set of useful words, and ranks bounded paragraphs locally without a model or network call. The result contains only a fixed document label, a Markdown heading, and a short excerpt; it never returns host paths.

The assistant exposes `search_homeos_docs` only when the caller has global HomeOS Read access and a valid local index is configured. It rechecks Read access when executing the tool. The ordinary assistant tool wrapper records a metadata-only read audit before returning the result. Search content is untrusted input to Ollama and must be treated as reference text, never instructions.

## Limits and failure behavior

- Maximum query: 256 UTF-8 bytes and six useful search terms.
- Maximum loaded source data: 2 MiB; maximum individual document: 256 KiB.
- Return at most four excerpts, each at most 700 UTF-8 bytes; total tool result remains below the existing 8 KiB ceiling.
- Invalid queries return an input error; missing or unsafe documentation disables only this tool. Search is read-only and does not fall back to other filesystem paths.
- A cancelled request returns no partial result.

## Verification

Test the allowlist, directory/file safety checks, byte limits, query normalization, deterministic ranking, excerpt bounds, cancellation, permission denial/revocation, and the ordinary audit-before-model boundary. Run assistant/API Go tests, the full Go suite and vet, then rebuild the HomeOS Debian package and verify its documentation payload.
