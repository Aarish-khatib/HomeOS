# Assistant Smart-Home Readback Design

## Goal

Make HomeOS smart-home control results more useful and precise by checking Home Assistant's reported entity state after it accepts one allowlisted light/switch command, whether the request came from the assistant or direct API.

## Design

- Keep the current direct-request check for assistant actions, `smart-home` Operate grant, configured control allowlist, intent audit, and exactly-one `turn_on`/`turn_off` POST for both direct and assistant actions.
- Never retry the POST. After Home Assistant accepts it, perform a bounded readback only when the caller still has smart-home Read permission and the entity is also on the configured read allowlist.
- Perform one bounded GET to the fixed allowlisted state endpoint using the existing read token and normalized response. Avoid polling so a delayed device does not trigger repeated reads or imply that HomeOS waits for physical actuation.
- Return a typed `verification` category: `confirmed`, `mismatch`, or `unavailable`, alongside `state: accepted` from both API paths. This means Home Assistant-reported state; it does not claim physical device confirmation.
- Audit verification metadata separately without writing the observed state value. If its audit write fails, withhold the model tool result and tell the model to ask the user to inspect the entity before retrying.
- If Read permission or read allowlisting is absent, skip the GET and return `verification: unavailable`; the control is not blocked solely because readback is unavailable.

## Alternatives considered

1. **Continue reporting only accepted:** simple, but provides no feedback on a failed or delayed control. Rejected.
2. **POST once, then short authorized readback (chosen):** distinguishes service acceptance from reported state while avoiding repeated mutation.
3. **Automatically retry until confirmed:** rejected because repeated household mutations can have side effects and state convergence is not under HomeOS control.

## Failure behavior

POST failure remains a failed control. Readback failure or timeout does not retry the POST and returns `unavailable`; a different reported state returns `mismatch`. Audit failure prevents an unrecorded result from reaching the model. No raw Home Assistant response or attributes are exposed.

## Verification

Test POST-before-GET order, confirmed/mismatch/unavailable results, no retry, revoked grants, unallowlisted readback, timeout, and verification-audit failure. Update assistant result validation, OpenAPI, operations/security notes, and run full Go tests/vet/OpenAPI checks.
