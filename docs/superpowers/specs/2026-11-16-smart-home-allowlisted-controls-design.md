# Smart Home Allowlisted Controls Design

## Goal

Allow a caller with smart-home `Operate` permission to issue one explicit `turn_on` or `turn_off` request to a small operator-configured Home Assistant light/switch allowlist, including through Jarvis, without exposing arbitrary Home Assistant services or entity attributes.

## Contract

- Keep the current read-only token/entity allowlist unchanged. Controls require a separate root-configured `HOMEOS_HOME_ASSISTANT_CONTROL_TOKEN` and `HOMEOS_HOME_ASSISTANT_CONTROL_ENTITY_IDS`; this prevents granting the existing reader token write power by accident.
- The control client accepts only allowlisted `light.*` and `switch.*` entities and the fixed `turn_on` / `turn_off` services. It derives the domain from the validated entity ID, posts one exact `entity_id` body to the configured private Home Assistant origin, disables proxy and redirect behavior, uses the existing short timeout, and discards bounded response content.
- Add a device-proof/CSRF-protected `POST /api/v1/modules/smart-home/entities/{entityID}/actions` route with strict `{service}` input and current `smart-home` `Operate` permission. Audit intent before any upstream request and record the outcome afterward. Return only normalized action identity and accepted state.
- Add a fixed `control_smart_home` assistant tool only when the caller has current smart-home `Operate` permission and the configured write allowlist is nonempty. It may be called only for a direct request, supports one action per turn, and returns a typed `smart_home_control` action record separately from generated prose. It may not unlock, open, close, arm, disarm, adjust climate, run scripts, call arbitrary services, or control non-allowlisted devices.
- Direct API and assistant actions share the same control client and allowlist. Read access remains separately authorized and audited.

## Failure and recovery

If audit-intent persistence fails, do not call Home Assistant. If the upstream request times out or returns a non-success response, return only a fixed failure; the physical outcome may be uncertain and the caller can read the configured entity state. Never repeat a control call automatically. If outcome audit fails after a successful Home Assistant response, return an uncertainty error and retain the earlier intent audit. The Home Assistant bearer token is never included in logs, assistant context, responses, or tool results.

## Verification

Tests cover config all-or-none validation, duplicate/unsafe control IDs, separate-token requirement, fixed domain/service/body, allowlist denial, redirect/proxy refusal, bounded upstream response, request audit before mutation, current `Operate` checks, revoked devices, assistant direct-request instruction, one-action cap, sanitized typed output, OpenAPI, full Go suite/vet, and matched package verification/install.

## Limits

This is an opt-in light/switch slice. No users, credentials, NVRs, locks, covers, alarms, climate, scenes, scripts, or generic service calls are supported.
