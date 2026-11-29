# Minecraft offline launch session design

## Goal

Allow an already verified Microsoft/Minecraft Java account to launch an installed instance when the network is unavailable, while preserving official account sign-in and refusing arbitrary offline usernames.

## Current gap

The account service keeps only the Xbox account ID, username, and Microsoft refresh token. Restoring a session always contacts Microsoft, Xbox, and Minecraft Services. The launch engine requires an unexpired Minecraft access token and always passes `userType: "msa"`. Therefore, cached game files alone do not currently enable an offline launch.

## Selected behavior

- Only a profile returned by a successful official Microsoft/Xbox/Minecraft sign-in and entitlement check can be used offline.
- Save that profile's Minecraft UUID and username alongside the existing account credential in the OS credential store. Never put either credential or token in ordinary settings, logs, URLs, or process environment.
- Add an explicit offline restore operation. It reads the cached account/profile locally and makes no network calls. Existing credential records without a cached Minecraft UUID remain valid for online refresh, but offline restore asks the user to sign in online once to populate it.
- Offline launch uses the cached Mojang profile UUID and username, passes no Microsoft refresh token and no expired Minecraft access token, and lets the pinned XMCL core create its throwaway local launch token. Online launch keeps its existing unexpired-session checks and `msa` mode.
- Offline mode does not download missing game files or claim that online multiplayer authentication is available. Pinned XMCL's default launch prechecks validate the installed client JAR and libraries, and may extract already-cached native libraries or link already-cached legacy assets locally; missing/corrupt required files fail launch. Normal profile and filesystem validation, Java checks, instance locks, descriptor-pinned process launch, and memory limits remain in force.
- Account switching and sign-out continue to use the account ID. Offline restore cannot manufacture an account from a username or accept caller-provided UUID/name fields.

## Interfaces and data flow

`StoredMicrosoftCredential` gains an optional, validated `profileID` for backward compatibility. Successful sign-in and online restore persist the current verified profile ID. `MinecraftAccountService.restoreOffline(accountId)` loads one OS-keyring record and returns a discriminated offline launch session only when the stored account ID, UUID, and username are valid. It performs no fetch.

Launch sessions become a discriminated union. Online sessions require a live access token and expiry as before. Offline sessions contain only a verified cached account/profile identity. `launch.ts` maps online sessions to `userType: "msa"` and offline sessions to `userType: "legacy"`, omitting `accessToken` in offline mode so XMCL generates a fresh random local token rather than reusing an expired or refresh token.

## Failure handling and safety

- Locked/unavailable OS keyring, absent account, legacy record without `profileID`, malformed UUID/name, incomplete installed artifacts, unsupported Java, unsafe paths, or launch failure returns a bounded safe error and starts no process. The launch prechecks do not have a downloader; they fail on unavailable/corrupt cached JARs or libraries.
- Online refresh failure does not silently switch to offline mode. Offline launch requires an explicit offline restore request.
- Offline launch does not assert account ownership beyond the last successful entitlement-verified sign-in. Revocation or account changes cannot be checked without a network connection.
- The game may not authenticate to online-mode multiplayer servers while offline. The launcher does not claim to bypass that requirement.
- Only the typed launch session is returned; no refresh token is returned to a caller.

## Verification

Tests must prove that a verified profile is persisted, legacy keyring data can still be refreshed online, offline restore makes zero network requests, arbitrary or malformed identity fields are rejected, sign-out removes the cached profile, offline launch passes the cached UUID/name but no stored access/refresh token, and online sessions still reject expired tokens. Existing Linux descriptor-pinned launch tests and Windows fail-closed behavior must continue to pass. Real offline gameplay and target-device qualification remain release gates.
