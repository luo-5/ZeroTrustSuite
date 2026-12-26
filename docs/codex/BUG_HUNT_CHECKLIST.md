# Phase 1: Deep Bug-Hunt & Hardening Checklist (Codex Audit)

> Execute this phase **before** starting Phase 2 feature waves. Focus on real, reproducible defects, edge-case crashes, security leaks, concurrency races, and protocol mismatches. Do **not** perform speculative cosmetic rewrites.
> Every confirmed bug fix MUST include a focused unit/integration regression test and be logged in `docs/codex/PROGRESS.md`.

---

## Target 1: Concurrency, Sync Merge & State Consistency

Audit files:
- `authenticator/src/main/java/net/zerotrust/authenticator/sync/PullMergePlanner.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/sync/AuthSyncCoordinator.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/ui/AuthenticatorViewModel.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/ui/AuthViewModelSyncDelegate.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/sync/NotesMergePlanner.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/sync/NotesSyncCoordinator.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/ui/NotesViewModel.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/ui/NotesSyncDelegate.kt`

Check specifically:
1. **Edit-vs-Delete Tombstone Boundaries**: What happens when Device A deletes an account/note while Device B edits it with a newer or equal `updatedAt`, or when legacy tombstones interact with V2 hashed tombstones? Verify deterministic, documented, data-safe conflict resolution.
2. **HOTP Counter Merge**: When both local and remote copies of an HOTP account advance `counter`, ensure merge preserves `max(local.counter, remote.counter)` (or handles conflict without silently regressing counter).
3. **Concurrent User Edits / Manual Lock During Active Sync**: What happens if the user locks the vault, switches sync key, or edits/deletes an item while an async cloud pull/push is in flight? Ensure in-flight sync results cannot resurrect cleared plaintext into a locked UI state or overwrite newer local edits.
4. **Rollback Watermark Atomicity**: Verify `RollbackStateStore` behavior when push fails mid-flight after local state preparation, or when switching relay URL / rotating sync key / restoring an older version via `CloudVersionPickerScreen`.

---

## Target 2: Lifecycle, Lock Screen & Anti-Lockout Recovery Paths

Audit files:
- `core-crypto/src/main/java/net/zerotrust/crypto/AuthBoundKeyManager.kt`
- `core-crypto/src/main/java/net/zerotrust/crypto/BiometricCryptoHelper.kt`
- `core-crypto/src/main/java/net/zerotrust/crypto/MonotonicAutoLockController.kt`
- `core-crypto/src/main/java/net/zerotrust/crypto/PinAttemptLimiter.kt`
- `core-ui/src/main/java/net/zerotrust/ui/lock/ZeroTrustLockScreen.kt`
- `core-ui/src/main/java/net/zerotrust/ui/lock/ZeroTrustLockedRecoverySheet.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/sync/AuthLockedRecoveryExecutor.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/sync/NotesLockedRecoveryExecutor.kt`

Check specifically:
1. **Strong Biometric Key Invalidation (`KeyPermanentlyInvalidatedException`)**: When a user enrolls/removes a fingerprint on Android, verify both apps catch invalidation cleanly without crashing, do not falsely quarantine valid `.enc` vaults as `.corrupt.*`, and guide the user cleanly into PIN / `.ztbak` / cloud sync key / NFC Shamir recovery.
2. **Process Death & Configuration Change Resilience**: Check `MainActivity`, ViewModel initialization, pending SAF export buffers (`pendingExportPayload`, `NotesPendingExportBuffer`), and NFC wizard state across rotation and process recreation — ensure locked state never silently bypasses startup lock and no sensitive buffers leak.
3. **Known Spot Audit — Keyboard & Window Hardening Sweep**:
   - **Pre-identified finding**: `core-ui/src/main/java/net/zerotrust/ui/sync/RelayEndpointConfigSection.kt` currently omits `keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)` on its relay admission key `OutlinedTextField`.
   - Sweep **all** `OutlinedTextField` / `TextField` / `BasicTextField` inputs across `:core-ui`, `:authenticator`, and `:secure-notes` that handle passwords, passphrases, sync keys, relay admission keys, TOTP secrets, or PINs; ensure every single one disables autocorrect and sets password keyboard type where appropriate.
   - Sweep all sensitive screens, sheets, and dialogs to ensure `HardenSensitiveWindow()` runs inside the actual window (especially `Dialog` / `ModalBottomSheet` windows).

---

## Target 3: Malformed Inputs, Parsers, Codecs & NFC Robustness

Audit files:
- `authenticator/src/main/java/net/zerotrust/authenticator/OtpUriParser.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/GoogleMigrationParser.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/TotpGenerator.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/nfc/*`
- `core-crypto/src/main/java/net/zerotrust/crypto/Base32Codec.kt`
- `core-crypto/src/main/java/net/zerotrust/crypto/NfcShamirCodec.kt`
- `core-crypto/src/main/java/net/zerotrust/crypto/NfcNtag21xProtector.kt`
- `core-sync/src/main/java/net/zerotrust/sync/ZeroTrustEnvelopeV3.kt`
- `core-sync/src/main/java/net/zerotrust/sync/LegacyEnvelopeDecoder.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/MarkdownRenderer.kt`
- `secure-notes/src/main/java/net/zerotrust/notes/MarkdownInlineParser.kt`

Check specifically:
1. **OTP / Migration Edge Cases**: Missing Base32 padding, lowercase/whitespace/hyphen secrets, percent-encoded colons/spaces/Unicode in issuer/account label, non-30s periods (`15`, `60`, invalid `0` or negative), `SHA256` / `SHA512`, `8` digits, malformed protobuf varints/truncated `otpauth-migration://` payloads, and batch exports with 30+ accounts.
2. **Corrupted Envelopes & Backups**: Truncated JSON, huge nesting, missing fields, cross-namespace replay (`.ztbak` from auth imported into notes or vice versa), invalid Base64, tampered AAD/ciphertext, extreme Argon2 KDF parameters crafted to trigger OOM/DoS on import (verify upper bounds on `memoryKb`, `iterations`, `parallelism` in `ZeroTrustEnvelopeV3` / `Argon2Kdf`!).
3. **NFC NDEF & Shamir Edge Cases**: Truncated/corrupted `zt:s` and `zt:v` records, invalid `k`/`n` thresholds (`k=0`, `k>n`, duplicate share indices), multi-byte UTF-8 boundary truncation in `NfcCompactVaultCodec`, and capacity checks for NTAG213 (137B usable) vs NTAG216 (888B usable).
4. **Markdown Parser Safety**: Deeply nested emphasis/brackets/backticks or very long lines in `MarkdownInlineParser.kt` / `MarkdownRenderer.kt` causing quadratic blowup or index-out-of-bounds exceptions.

---

## Target 4: Relay Client & Server v4.1 Protocol Alignment

Audit files:
- `core-sync/src/main/java/net/zerotrust/sync/RelayApiClient.kt`
- `core-sync/src/main/java/net/zerotrust/sync/RelayEndpointValidator.kt`
- `core-sync/src/main/java/net/zerotrust/sync/RelayHttpExecutor.kt` (if present)
- `server/tokyo_sync_relay.py`
- `server/test_tokyo_sync_relay.py`

Check specifically:
1. **HTTP Status & Error Mapping**: Verify `RelayApiClient` translates `401` (missing admission key / bad auth token), `403` (invalid admission key / token mismatch), `404` (empty vault vs missing version), `413` (payload too large), `429` (rate limited), `507` (vault quota full), and `3xx` (blocked redirect) into clear, sanitized user-facing messages without leaking secrets or stack traces.
2. **Keep-Alive & Network Timeouts**: Verify socket/read timeouts, bounded response streaming, and clean stream closing on error responses.
3. **Server v4.1 Concurrency & Index Integrity**: Audit `tokyo_sync_relay.py` for race conditions between `_QUOTA_LOCK` and `_get_vault_lock`, `index.json` lazy rebuild when a version file is corrupted/partially written, rate-limiter dictionary eviction under high distinct-IP churn, and path sanitization across all endpoints (`/api/sync/*`, `/api/sync/v2/*`).

---

## Target 5: Privacy Side-Channel & Memory Hygiene Audit

Audit files:
- `secure-notes/src/main/java/net/zerotrust/notes/NotePrivacyPolicy.kt`
- `core-crypto/src/main/java/net/zerotrust/crypto/SecureClipboard.kt`
- `authenticator/src/main/java/net/zerotrust/authenticator/TotpGenerator.kt`
- All `AndroidManifest.xml` & `proguard-rules.pro`

Check specifically:
1. Ensure locked notes never leak titles, tags, previews, or sort-order hints in search, sidebar, trash, archive, or version-picker views while locked.
2. Ensure `TotpGenerator` caches, clipboard pending hashes, and ViewModel plaintext lists are completely cleared upon lock and `onCleared()`.
3. Verify ProGuard rules strip `android.util.Log` calls in Release and keep all required BouncyCastle / Compose / Biometric classes without runtime reflection crashes.

---

## Phase 1 Exit Criteria

- [ ] All 5 target areas audited; every real bug fixed with minimal blast radius.
- [ ] Every fix backed by an automated regression test in Android JVM or Python `unittest`.
- [ ] Full verification gates pass (`./gradlew testDebugUnitTest assembleRelease --no-daemon --console=plain`, `python3 -m unittest discover -s server -v`, 0 Kotlin warnings, all `.kt <= 420` lines, 0 UI emojis).
- [ ] Findings and commit SHA(s) recorded in `docs/codex/PROGRESS.md`.
