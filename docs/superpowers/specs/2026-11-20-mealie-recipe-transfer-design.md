# Mealie recipe portability design

## Goal

Provide signed HomeOS API routes for exporting selected structured Mealie recipes and previewing then importing them into another Mealie installation running the exact supported build. The adapter handles portable recipe JSON only; it does not move full-app backups, images, comments, household accounts, meal plans, or shopping lists.

## Upstream contract

The pinned Mealie `3.31.0` API returns a complete structured recipe from `GET /api/recipes/{slug}`. `POST /api/recipes/create/html-or-json` accepts a complete Mealie export as JSON and creates one recipe. Mealie's importer reconstructs recipe ownership for the receiving account, remaps organizers and ingredient references, removes copied image/assets/comments, and can partially fail across separate recipe requests. HomeOS therefore uses one upstream request per recipe and reports partial or unknown outcomes without retrying a consumed preview.

The official feature guide documents full-structure JSON import, including ingredients, units, steps, notes, tools, tags, and categories. API authentication uses user-generated long-lived tokens; source and target credentials are supplied per request and never stored in previews. Preview binding uses the UUID returned by `/api/users/self`, not a display name. The contract is pinned to the signed `3.31.0` manifest and exact image digest; upgrades require requalification.

## Routes and behavior

- `POST /api/v1/apps/mealie/portable-export`: app Operate, signed request, JSON body with a PAT and 1–25 recipe slugs. Fetch each recipe from the fixed installed app endpoint; reject the whole export if any recipe fails or is invalid. Strip image, asset, comment, direct owner IDs, and source group identifiers; keep structured content and set a neutral root group UUID so Mealie recognizes its own export format. Return a deterministic ZIP with `manifest.json` and numbered JSON recipe entries. Output uses `no-store` and `nosniff`.
- `POST /api/v1/apps/mealie/portable-imports`: app Operate, signed bounded multipart request containing a PAT and the ZIP. Validate the complete archive in memory; allow at most 25 JSON recipes and 8 MiB compressed / 32 MiB expanded. Reject duplicate keys, unsafe entries, unsupported members, malformed JSON, or an invalid HomeOS manifest. Use pinned `GET /api/users/self` to bind the preview to the PAT's actual UUID account. Probe target conflicts by recipe slug with the same PAT. Duplicate archive slugs and existing target slugs use fixed `SKIP`; preview reveals only recipe names and aggregate conflict counts, never ingredient text, image references, IDs, or paths. Store one-use claims in memory bound to owner, device, account UUID, installed manifest digest, archive digest, and preview digest for five minutes.
- `POST /api/v1/apps/mealie/portable-imports/{previewID}/commit`: app Operate, signed multipart request with the exact archive, matching path/body preview IDs, matching preview digest, a fresh target PAT and `confirm:true`. Recheck the authenticated account and installed build, audit before upstream activity, recheck destination slugs, consume the preview before the first create, then create non-conflicting recipes in archive order. A certain rejection after earlier creations is `partial`; a certain first rejection is `failed`; a transport/server/malformed-success outcome that may have applied a recipe is `unknown`; none permits replay.

## Security and failure handling

Only the signed installed Mealie service, internal port 9000, and fixed API paths are reachable. Redirects and ambient proxies are disabled. Client errors and audit records omit credentials, recipe contents, upstream bodies, archive bytes, and user-supplied slugs. Inputs are size/count bounded; JSON decoding rejects duplicate keys, trailing values, excessive nesting and invalid UTF-8, while the top-level transfer manifest rejects unknown fields. The archive is never extracted to disk. A concurrency slot bounds archive memory and upstream activity. No imported URL is fetched: commits use only Mealie's complete-export JSON route with URL empty.

## Qualification

Unit/API tests cover archive validation, redaction, account/build/device binding, conflict `SKIP`, stale/replayed previews, partial and unknown outcomes, and authorization/audit ordering. Two opt-in disposable exact-image tests pass: the adapter test transfers structured recipes between separate accounts, and the signed HomeOS-route test exercises live export, collision `SKIP`, commit, target ownership and structured fields. The signed-route test also drops a response after Mealie has applied a create; HomeOS reports `unknown`, and the consumed preview cannot be replayed. Both tests remove their containers and private networks. Full source tests, vet, OpenAPI parsing and matched amd64/arm64 packages are separate release evidence; native Ubuntu and target hardware remain open.

## Deliberate limitations

This is recipe interchange, not an app-level backup. It does not include recipe images/assets/comments, meal plans, cookbooks, shopping lists, household settings, or full Mealie state. Upstream create operations are non-transactional; HomeOS never claims rollback or automatic retry after an uncertain result.
