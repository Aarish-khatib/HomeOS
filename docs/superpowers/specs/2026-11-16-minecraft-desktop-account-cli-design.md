# Minecraft Desktop Account CLI Design

## Goal

Make the existing Microsoft/Minecraft account service usable on a paired desktop without sending account secrets through HomeOS or requiring a visual client.

## Design

Add local `sign-in` and `sign-out` commands to the paired Minecraft desktop agent. Sign-in uses the configured public Microsoft client ID, a fixed `http://localhost:53682/oauth/callback` redirect, and the existing PKCE/state verification and Minecraft entitlement checks. A command-line client ID override is saved as public configuration in the private worker file so future refreshes use the same application. Sign-in starts the loopback listener before displaying the authorization URL, stores the refresh credential only in the OS keyring, and prints only the verified Minecraft username and account ID. Access tokens, refresh tokens, authorization codes and callback URLs never enter logs or stdout. Sign-out accepts one validated account ID and removes that keyring entry.

The redirect port is intentionally stable to give the user a clear app-registration value and avoid picking an unbound port. A port collision fails with a sanitized error and can be resolved by stopping the other listener. Microsoft documents HTTP localhost redirects for native applications and ignores the port during localhost redirect matching; the registered path must still match. The client ID remains user-supplied during pairing; HomeOS does not bundle a shared Microsoft app registration.

## Verification

Test command parsing and strict account IDs, callback listener readiness and state validation, and ensure sign-in output contains no tokens or authorization code. Run client typecheck/build and full client tests. Keep graphical gameplay and real user account qualification as external release gates.
