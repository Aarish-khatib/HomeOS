# Private Push-to-Talk Transcription Design

## Goal

Add the first server-side voice capability to the existing local assistant without turning voice recognition into an implicit command channel. The phone client sends an explicit, bounded push-to-talk recording and receives text it can show for review.

## Design

- HomeOS accepts raw 16 kHz mono signed 16-bit little-endian PCM, at most 20 seconds (640,000 bytes). It does not accept a URL, file path, encoded container, or caller-selected speech endpoint.
- Speech recognition is opt-in through `HOMEOS_WYOMING_STT_ADDRESS`, which must be a literal IPv4 or IPv6 loopback address and explicit port. HomeOS uses the Wyoming TCP event sequence (`describe`/`info`, `transcribe`, `audio-start`, bounded `audio-chunk` events, `audio-stop`, `transcript`).
- The request requires the same enrolled session, signed device proof, origin/CSRF checks, and single in-flight assistant slot as text assistant calls. Calls have a strict deadline and fixed request/response limits.
- HomeOS holds audio in memory only, clears its processing buffer after use, and never writes it to logs, audit records, database, or disk. The operator must separately configure the local ASR service not to retain audio or transcripts because HomeOS cannot control that service's storage policy. The audit record contains only action, configured local provider label, and outcome. The returned transcript is no-store and bounded.
- Transcription does not call Ollama, expose assistant tools, or cause an action. The client must display the transcript for review and submit any accepted text through the existing `/assistant/turn` endpoint, where normal authorization and direct-request checks apply.
- When the service is unconfigured, the route fails closed as unavailable. No speech model is downloaded or managed by HomeOS in this slice.

## Alternatives considered

1. **Direct speech-to-action:** lower interaction latency, but ASR errors could trigger household mutations. Rejected for this first voice slice.
2. **Local-only transcript endpoint (chosen):** requires a user review step, isolates ASR from tool execution, and fits the existing local Wyoming ecosystem.
3. **Cloud speech API:** simpler provider setup, but sends private household audio off-device. Rejected.

## Failure behavior

Malformed or oversized audio is rejected before contacting the speech service. Connection, framing, timeout, invalid transcript, or audit failures produce a generic error without returning transcript text. Service errors, transcripts, and audio are not logged. A metadata audit failure withholds the transcript.

## Verification

Test address validation, wire framing and PCM chunking against an in-process fake Wyoming service, strict body bounds, transcript validation, audit failure behavior, and the full Go suite/vet/OpenAPI parse. Physical microphone capture, real Wyoming model quality, phone recording compatibility, and target hardware performance remain external qualification gates.
