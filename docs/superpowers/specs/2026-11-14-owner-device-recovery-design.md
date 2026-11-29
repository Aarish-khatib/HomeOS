# Owner device recovery design

## Goal

Let the household owner enroll a replacement device after a device is lost or compromised, without editing SQLite directly or weakening the configured OIDC identity check. This feature does not recover a locked or deleted identity-provider account.

## Current behavior

First-owner setup accepts a one-time bootstrap token only while the HomeOS user table is empty. An unknown device can start OIDC sign-in, but callback enrollment calls `ClaimFirstOwner`, which rejects the request after the first owner exists. A replacement device therefore cannot obtain a HomeOS session through the supported flow.

## Recommended flow

1. An operator with local root access can first list an owner's enrolled device IDs using a read-only command. To issue recovery, the operator runs the command while `homeos.service` and `homeos-host.service` are inactive, supplying the existing owner's exact OIDC subject, one or more existing device IDs to revoke, and a protected output file path.
2. The command creates a cryptographically random recovery code, stores only its SHA-256 digest with the bound OIDC subject, revocation list, and a ten-minute expiry, then publishes the code to a mode-0600 file without replacing an existing file.
3. A replacement device creates a new device ID and Ed25519 keypair and submits its public key, label, and recovery code through the existing OIDC login flow.
4. In one SQLite transaction, the callback must confirm that the OIDC subject is the active, already-enrolled owner; the code is unused and unexpired; the new device ID is unused; and each requested old device belongs to that subject. It then revokes the listed devices, inserts the replacement device, consumes the code, and records an audit event.
5. The callback issues the normal short-lived HomeOS session only after the transaction succeeds. Other devices and grants remain unchanged.

## Trust and failure behavior

- The recovery code grants one replacement-device enrollment for one OIDC subject. It cannot create an owner, enable a disabled user, change roles, or bypass OIDC.
- Only a root-run local command can issue a code. It fails if either HomeOS service is active, preventing concurrent direct SQLite writes.
- Raw recovery codes are never stored in SQLite or logs. Database writes and device revocations are atomic; failed validation leaves the code unconsumed and all devices unchanged.
- Codes expire after ten minutes and are single-use. Login rate limits remain in force.
- The operator explicitly names devices to revoke. This invalidates their future API access while preserving other household devices.
- Losing access to the upstream identity provider still requires that provider's account-recovery process.
- The recovery command and endpoint must reject symlinked or unsafe token/database paths, publish the token file atomically with mode `0600`, and avoid overwriting a prior recovery file.

## Scope

This adds the recovery grant schema and store transaction, the root-only recovery-code command, the OIDC-bound replacement-device callback path, audit records, API contract, operational/security documentation, and focused automated coverage. It does not add account creation, password recovery, self-service device enrollment, UI, or app-data restore.

## Acceptance criteria

- A valid code can enroll exactly one new device for the bound active OIDC subject and revoke only the requested devices in the same committed transaction.
- A wrong subject, expired/replayed code, disabled or absent user, duplicate device ID, or foreign revocation target is rejected without partial state changes.
- The first-owner flow remains limited to an empty user table and continues to consume its distinct bootstrap token.
- The root command refuses non-root execution and active HomeOS services; recovery files are private, atomically published, and not overwritten.
- API, store, command, and package documentation describe the same behavior and explicitly state that OIDC account recovery remains external.
- The Linux amd64 and arm64 builds pass, and unit tests cover successful enrollment, each rejection case, atomic revocation, expiry, replay, and first-owner isolation.
