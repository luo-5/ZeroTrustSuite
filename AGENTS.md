# ZeroTrustSuite — Agent & Contributor Engineering Guide

This repository contains **ZeroTrustSuite** (baseline `v3.0.1`), a zero-knowledge end-to-end encrypted (E2EE) Android security suite with a blind storage sync relay. Any automated coding agent (Codex, Antigravity, etc.) or human contributor **must** follow all rules in this file.

## 1. Repository Architecture (5 Android Modules + Blind Relay)

| Module / Path | Responsibility |
| --- | --- |
| `:core-crypto` | Android Keystore V2 (`*_v2` aliases + domain-isolated AAD), `SecureBytes`, `WipeableByteArrayOutputStream`, `AeadCipher` (AES-256-GCM), `Argon2Kdf`, `PinHasher` / `PinAttemptLimiter`, `AuthBoundKeyManager` (Strong Biometric `CryptoObject`), NFC NTAG21x / Shamir codecs, `PreOpSnapshotStore`, `WindowHardener`, `RuntimeSecurityAuditor` |
| `:core-sync` | `ZeroTrustEnvelopeV3` (full-metadata AAD + rollback chain), `RollbackStateStore`, `LegacyEnvelopeDecoder` (V1/V2 backward compatibility), `RelayApiClient`, build-time `network_security_config.xml` & `BuildConfig` relay injection |
| `:core-ui` | Unified Material 3 Expressive `ZeroTrustTheme` (4 palettes), `ZeroTrustLockScreen`, `ZeroTrustLockedRecoverySheet`, `BiometricReAuthGate`, `SecurityCenterScreen`, `SyncBackupCenterScreen`, `CloudVersionPickerScreen`, NFC 3-step wizard |
| `:authenticator` | Minimalist Plan-A single-page TOTP/HOTP authenticator (`net.zerotrust.authenticator`): search, privacy mask, 3-item add sheet, Google migration import/export, `.ztbak`, NFC Shamir & Compact Vault backup, conflict resolver |
| `:secure-notes` | Keep-style E2EE secure notes (`net.zerotrust.notes`): Markdown & checklist editor, tags/archive/trash, per-note privacy lock & side-channel isolation, `.ztbak` / `.ztnote` import/export, versioned blind sync |
| `server/` | Python 3.10+ stdlib-only blind sync relay `tokyo_sync_relay.py` (v4.1) and integration test suite `test_tokyo_sync_relay.py` |
| `tools/` (planned) | Offline cross-platform recovery CLI & tests (when implemented in Wave 5) |
| `docs/codex/` | Temporary bug-hunt & v3.1 roadmap specifications (removable after completion) |

## 2. Non-Negotiable Hard Rules (CI & Security Gates)

1. **100% Backward Compatibility (Zero Data Loss)**:
   - NEVER rename, delete, or alter existing Android Keystore aliases:
     - `:authenticator`: `ZT_Auth_Vault_Key`, `ZT_Auth_Vault_Key_v2`, `ZT_Auth_SyncKey_Hardware`, `ZT_Auth_SyncKey_Hardware_v2`, `ZT_Auth_StrongBio_Key`
     - `:secure-notes`: `ZT_Notes_Vault_Key`, `ZT_Notes_Vault_Key_v2`, `ZT_Notes_Bio_Token_Key`, `ZT_Notes_Bio_Token_Key_v2`, `ZT_Notes_SyncKey_Hardware`, `ZT_Notes_SyncKey_Hardware_v2`, `ZT_Notes_StrongBio_Key`
   - NEVER break existing Wave 0 golden compatibility test vectors (`GoldenCryptoCompatibilityTest`, `GoldenAuthCompatibilityTest`, `ZeroTrustEnvelopeV3Test`, `E2eeSyncProtocolTest`) covering V1/V2/V3 `.ztbak`, `.ztnote`, cloud packets, and NFC `zt:s` / `zt:v` formats.
   - Any new fields added to `TotpAccount`, `SecureNote`, or sync envelopes MUST have safe defaults so older vaults and backups deserialize cleanly.
2. **Kotlin File Size Gate (`<= 420` lines)**:
   - Every `.kt` file under `*/src/**` MUST be `<= 420` lines (enforced by `.github/workflows/ci.yml`). Split cohesive helpers/screens proactively instead of growing god classes.
3. **Zero UI Emojis**:
   - Production UI code in `:core-ui`, `:authenticator`, and `:secure-notes` (`src/main/**/*.kt`) MUST contain **zero** Unicode emojis (enforced by CI). Use Material Icons vector icons exclusively.
4. **Zero Kotlin Compiler Warnings**:
   - All Gradle compilation and test tasks MUST complete with **0 Kotlin warnings**.
5. **Security & Privacy Invariants**:
   - High-risk operations (viewing/copying/rotating sync key, disabling startup lock, plaintext export, overwriting vault/sync key, modifying relay settings, printing emergency kit) MUST go through `BiometricReAuthGate`.
   - Every sensitive screen and sensitive `AlertDialog` MUST apply `HardenSensitiveWindow()` inside its own window (`FLAG_SECURE` + overlay blocking).
   - Every password / passphrase / secret key text field MUST set `KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false)` (and visual toggle where appropriate).
   - Sensitive `ByteArray` / `CharArray` buffers MUST be zeroed in `finally` blocks (`Arrays.fill` / `SecureBytes.use`).
   - NEVER call `Ndef.makeReadOnly()` on physical NFC tags (only reversible NTAG21x `PWD_AUTH` is permitted).
   - NEVER weaken `network_security_config.xml` for release builds (cleartext HTTP is strictly forbidden in Release).
   - NEVER commit `local.properties`, `.relay_backups/`, `*.keystore`, `*.jks`, `*.ztbak`, `*.ztnote`, real domains/IPs, real SPKI pins, personal emails, or host-specific absolute paths.
6. **UI Simplicity**:
   - Preserve `:authenticator` Plan-A single-page layout (do not introduce heavy multi-tab chrome or multi-layer nested `AlertDialog` chains). Use full-screen secondary routes for complex flows and `ModalBottomSheet` for quick choices.

## 3. Verification Commands (Must Pass Before Every Commit)

Run all three gates before committing each wave:

```bash
# 1. Android JVM unit tests + R8 Release build (placeholder relay mode)
./gradlew testDebugUnitTest assembleRelease --no-daemon --console=plain

# 2. Blind relay server unit tests (and CLI tests once tools/ is added)
python3 -m unittest discover -s server -v

# 3. Static & secret-leak gate (line limit <= 420, 0 UI emojis, forbidden files/patterns)
python3 - <<'PY'
import pathlib, re, subprocess, sys
root = pathlib.Path(".")
errors = []
for mod in ("core-crypto", "core-sync", "core-ui", "authenticator", "secure-notes"):
    for p in (root / mod / "src").rglob("*.kt"):
        n = len(p.read_text(encoding="utf-8").splitlines())
        if n > 420:
            errors.append(f"LINE_LIMIT: {p} ({n} > 420)")
emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
for mod in ("core-ui", "authenticator", "secure-notes"):
    for p in (root / mod / "src" / "main").rglob("*.kt"):
        for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if emoji_re.search(line):
                errors.append(f"UI_EMOJI: {p}:{idx}")
if errors:
    print("\n".join(errors))
    sys.exit(1)
print("Static gate OK")
PY
```

## 4. Workflow & Git Hygiene for Multi-Wave Tasks

- Work sequentially through `docs/codex/BUG_HUNT_CHECKLIST.md` first, then Waves 1–8 in `docs/codex/FEATURE_SPEC_v3.1.md`.
- Update `docs/codex/PROGRESS.md` after every completed phase or wave with exact findings, test counts, max `.kt` line count, and commit SHA.
- Make clean, atomic commits (one commit per bug-hunt batch or feature wave). Do not bump `versionCode` / `versionName` until all planned waves pass final verification (target `versionCode = 5`, `versionName = "3.1.0"` in the final wave).
- Never touch real production user servers or external endpoints; use localhost/in-memory mock servers in tests.
