# Phase 2 & Phase 3: ZeroTrustSuite v3.1 Feature Specification

> Execute sequentially by Wave **after** Phase 1 (`BUG_HUNT_CHECKLIST.md`) is complete and green.
> Follow every rule in root `AGENTS.md`. Commit after each wave passes all CI gates.
>
> **Explicitly Out of Scope (DO NOT IMPLEMENT)**:
> - Home-screen widgets / Quick Settings tiles / Wear OS companion
> - Duress PIN / decoy vault mode

---

## Phase 2 — P0 High-Priority Features (Waves 1–4)

### Wave 1: Relay Node Health Probe & Multi-Node Profile Switching

**User Value**: Let users self-test their blind sync relay (latency, server version, HTTPS/SPKI status, and `X-ZT-Relay-Key` admission validity) in one tap, and save/switch between multiple relay profiles (e.g., primary self-hosted VPS + local LAN/backup node).

**Requirements**:
1. **Health & Admission Probe (`:core-sync`)**:
   - Add `RelayApiClient.probeEndpoint(baseUrl, namespace, relayAdmissionKey, ...)`:
     - Calls `/health` (and if `relayAdmissionKey` is provided, optionally validates admission status without mutating any vault — e.g. lightweight authenticated check or `/health` + header validation; note server `/health` is unauthenticated by design, so verify whether a read-only `GET /v2/versions` with a probe-safe check or dedicated non-mutating check is cleanest without creating any server bucket!).
     - **Important**: Probing MUST NEVER create a persistent vault directory or token on the relay server! If server needs a lightweight `/api/sync/ping` or `HEAD`/optional auth check on `/health` when `X-ZT-Relay-Key` is supplied, document and keep 100% backward compatibility with existing v4.1 servers.
     - Returns `RelayProbeResult(reachable, latencyMs, serverVersion, maxVersions, admissionStatus, httpsVerified, message)`.
2. **Multi-Node Profile Store (`:core-sync` + app preferences)**:
   - Support saving up to 5 named relay profiles (`id`, `label`, `baseUrl`, `hasAdmissionKey`), with per-profile admission key encrypted via Keystore V2 (never stored in plaintext).
   - 100% backward compatible with existing single `KEY_CUSTOM_SERVER_URL` and `enc_relay_admission_key` (auto-adopt current active config seamlessly).
   - Switching active relay profile requires `ReAuthAction.MODIFY_RELAY_CONFIG` and does NOT wipe local vault data; handle `RollbackStateStore` cleanly per `(vaultId, normalizedRelayUrl)` or document rollback reset prompt on node switch so switching to a backup relay never falsely blocks legitimate syncs while still protecting against rollback on the same relay!
3. **UI (`:core-ui` `RelayEndpointConfigSection` / helper files <= 420 lines)**:
   - Add a clean "测试连接" (Test Connection) button displaying RTT ms, relay version, TLS status, and clear error feedback.
   - Add compact profile selector (chips or `ModalBottomSheet`) to save, switch, or delete backup relay nodes.
   - Ensure all secret fields enforce `KeyboardType.Password` + `autoCorrectEnabled = false`.
4. **Tests**: Unit tests for probe parsing/error mapping, multi-node persistence, and rollback-state behavior across relay nodes.

---

### Wave 2: Mainstream 2FA Importer & Compatible Exporter (`:authenticator`)

**User Value**: Frictionless offline migration into and out of ZeroTrust Authenticator without relying solely on Google Authenticator QR codes.

**Requirements**:
1. **Offline Importers (new modular package `authenticator/.../migration/`)**:
   - **Aegis JSON**:
     - Plaintext Aegis JSON (`db.entries` with `totp`/`hotp`, issuer, name, `info.secret`, `algo`, `digits`, `period`, `counter`).
     - Encrypted Aegis JSON (`header.slots` scrypt KDF + AES-256-GCM master key unwrap + `db` AES-256-GCM decrypt — pure JVM/BouncyCastle, zero network, zero new native deps!). Prompt user for Aegis vault password via `PassphraseInputSheet` when encrypted.
   - **2FAS (`.2fas` JSON)**:
     - Plaintext 2FAS JSON (`services[]` with `name`, `otp.account`, `otp.issuer`, `secret`, `tokenType`, `digits`, `period`, `algorithm`, `counter`).
     - Encrypted 2FAS (`servicesEncrypted` PBKDF2-HMAC-SHA256 + AES-256-GCM) with password prompt when detected.
   - **Ente Auth / Plaintext URI List (`.txt`)**:
     - Multi-line `otpauth://totp/...` and `otpauth://hotp/...` lines (skip blank lines and `#` comments).
   - Auto-detect format on file selection via SAF (`OpenDocument`), with graceful fallback error messages for unsupported/corrupted files.
2. **Import Safety & Reporting**:
   - Always take a `PreOpSnapshotStore` backup before applying imported accounts.
   - Deduplicate against existing accounts via `normalizedFingerprint()` (update HOTP counter if higher, otherwise skip duplicate).
   - Show a concise summary dialog/snackbar: imported count, skipped duplicates, invalid/unsupported count (never print raw secrets in error text).
3. **Compatible Export**:
   - Keep `.ztbak` (V3 encrypted) as the primary recommended export.
   - Add optional **"导出标准 URI 列表 (.txt)"** inside the advanced/backup export options — MUST require `BiometricReAuthGate` re-authentication, show a clear plaintext risk confirmation, and pass through `Notes/Auth` SAF ViewModel buffer (wiped on lock/`onCleared`/completion).
4. **Tests**: Dedicated unit test suite with synthetic fixtures for Aegis (plain + encrypted), 2FAS (plain + encrypted), Ente/multi-line URI, malformed inputs, and deduplication.

---

### Wave 3: Authenticator Daily UX Upgrades (Next-Code Preview, 30-Day Encrypted Trash & Lightweight Tag Filter)

**User Value**: Eliminate waiting at the end of a 30s TOTP window, protect against accidental deletion of critical 2FA tokens, and organize large token lists without breaking Plan-A minimalism.

**Requirements**:
1. **Data Model Compatibility (`TotpAccount.kt`)**:
   - Add optional fields with backward-compatible defaults:
     - `val tags: List<String> = emptyList()`
     - `val isTrashed: Boolean = false`
     - `val trashedAt: Long = 0L`
   - Ensure `toJson()` / `fromJson()` remain 100% compatible with V1/V2/V3 `.ztbak`, `NfcCompactVaultCodec`, and Wave 0 golden test vectors (when `tags` is empty and `isTrashed == false`, legacy decoding behaves identically).
2. **Next-Period TOTP Code Preview (`AccountCard.kt`)**:
   - When `otpType == OtpType.TOTP` and remaining seconds `<= 5`, display a subtle secondary monospace (`tnum`) label beneath the active code showing the next period's OTP (e.g., `下一组 123 456`).
   - When privacy mask is enabled, mask the next code identically (`••• •••`).
   - Keep 1s recomposition strictly isolated to leaf `AccountCodeAndCountdownRow` (zero regressions on lock/background tick suspension).
3. **30-Day Encrypted Trash (`AccountStorage.kt` + UI)**:
   - Deleting an account from the home screen moves it into encrypted trash (`isTrashed = true`, `trashedAt = now`) instead of immediate permanent deletion, with an Undo snackbar action.
   - Auto-purge trashed accounts older than 30 days on vault load/save (recording SHA-256 tombstones upon permanent purge).
   - Provide a clean "回收站" entry (accessible from Security/Sync hub or top-bar overflow/sheet without cluttering the 3-icon Plan-A top bar!) allowing single-item restore, permanent delete (with confirmation), or empty trash.
   - Sync merge (`PullMergePlanner`) must preserve trash state cleanly and only emit tombstones on permanent deletion.
4. **Lightweight Tag Filter**:
   - Allow assigning 1+ concise tags when adding/editing an account.
   - Keep Plan-A top bar unchanged (search, privacy mask, security/sync hub). Only when at least one active account has tags, render a compact horizontally scrollable `FilterChip` strip (`全部` + sorted distinct tags) above the account list.
   - Search matches issuer, account name, and tags.
5. **Tests**: Unit tests for next-code calculation across period boundaries, trash/restore/30-day expiry/tombstone behavior, sync merge with trashed items, and tag serialization compatibility.

---

### Wave 4: Secure Notes Encrypted Image Attachments & Cloud Version Diff Preview

**User Value**: Store sensitive visual items (recovery code screenshots, IDs, hardware diagrams) fully E2EE inside notes, and visually inspect what changed before restoring a cloud snapshot.

**Requirements**:
1. **Encrypted Image Attachments (`:secure-notes`)**:
   - Data model (`SecureNote.kt` + new `NoteAttachment.kt`):
     - `data class NoteAttachment(val id: String, val mimeType: String, val width: Int, val height: Int, val sizeBytes: Int, val sha256: String, val dataBase64: String)` (stored inside the encrypted vault payload — 100% E2EE at rest and in transit, zero plaintext files in external/cache storage!).
     - Backward-compatible default: `val attachments: List<NoteAttachment> = emptyList()`.
   - Strict size & memory guardrails:
     - Pick images via SAF / `ActivityResultContracts.PickVisualMedia` or `GetContent("image/*")`.
     - Downscale (max edge 1600px) and re-encode as WebP/JPEG on `Dispatchers.IO`, enforcing **<= 512 KB per image**, **<= 4 images per note**, and **total encoded vault budget <= 12 MiB** (safely below relay `16 MiB` limit; show clear user-friendly message if exceeded).
     - Strip EXIF metadata automatically by decoding via `BitmapFactory` and re-encoding fresh output.
     - Decode preview thumbnails on demand; full-screen viewer must apply `HardenSensitiveWindow()` and recycle/clear bitmaps when dismissed or vault locks.
     - Locked notes MUST hide attachment thumbnails/counts while locked (zero side-channel leakage).
2. **Cloud Version Diff Preview (`:core-ui` / `:secure-notes`)**:
   - Before confirming restore in `CloudVersionPickerScreen`, allow tapping "对比差异" (Compare Diff) after decrypting the selected historical snapshot.
   - Compute a clean pure-Kotlin diff summary (`NotesVersionDiffCalculator`):
     - Lists Added notes, Removed notes, and Modified notes (with concise line-level change preview).
     - **Privacy rule**: If any note is locked (`isLocked == true`) and not currently unlocked in session, mask its title and body diff (`私密便签已锁定，内容已隐藏`).
   - User can review diff and tap "确认恢复此版本" (which still takes a `PreOpSnapshotStore` backup first).
3. **Tests**: Unit tests for `NoteAttachment` JSON compatibility, size/count limit enforcement, locked-note attachment privacy isolation, and `NotesVersionDiffCalculator` (added/modified/removed + locked masking).

---

## Phase 3 — P1 Cross-Platform & Resilience Features (Waves 5–8)

### Wave 5: Standalone Offline Recovery CLI (`tools/zt_recovery_cli.py`)

**User Value**: Eliminate single-point hardware dependence on Android — if the phone is lost or broken, a user can recover 2FA codes and notes on any Linux/macOS/Windows computer using only their Sync Key and either `.ztbak`/`.ztnote` files or their blind relay URL.

**Requirements**:
1. **Location & Dependencies**:
   - Create `tools/zt_recovery_cli.py`, `tools/test_zt_recovery_cli.py`, `tools/requirements.txt`, and `tools/README.md`.
   - Use Python 3.10+ with `cryptography` (AES-256-GCM / HKDF / HMAC) and `argon2-cffi` (Argon2id). Provide clear error message if optional crypto packages are missing.
   - Wire `tools/test_zt_recovery_cli.py` into `.github/workflows/ci.yml` (installing `tools/requirements.txt` in the Python test job).
2. **Supported Commands**:
   - `zt_recovery_cli.py decrypt-backup <file.ztbak|.ztnote> [--namespace auth|notes] [--out <dir>]` — prompts securely via `getpass` (never requires passing secret on CLI argv, avoiding shell history leaks!), supports **V1, V2, and V3 (`ZeroTrustEnvelopeV3`)** auth backups, notes vaults, and single `.ztnote` exports.
   - `zt_recovery_cli.py totp <file.ztbak> [--watch]` — decrypts accounts in memory and prints live TOTP codes + remaining seconds (RFC 6238 SHA1/SHA256/SHA512, 6–8 digits, custom period) plus next code when `<= 5s`.
   - `zt_recovery_cli.py pull-relay --url <https://...> --namespace <auth|notes> [--relay-key-prompt] [--version <vid>] [--list-versions] [--out <file>]` — derives exact domain-separated `X-ZT-Vault-Id` and `X-ZT-Auth-Token` matching Android `SyncKeyStore` / `SyncNamespace`, pulls and decrypts locally.
   - `zt_recovery_cli.py export-markdown <notes.ztbak> --out <dir>` — exports decrypted notes as `.md` files with YAML frontmatter (optional `--include-locked` prompt).
3. **Cross-Platform Golden Vector Interop Tests**:
   - `tools/test_zt_recovery_cli.py` MUST verify exact byte-for-byte decryption against the **same Wave 0 golden vectors** used in Android `GoldenAuthCompatibilityTest` and `ZeroTrustEnvelopeV3Test`, plus live roundtrip against an in-process `server/tokyo_sync_relay.py` test instance.

---

### Wave 6: Printable Offline Emergency Kit (A4 PDF Generator)

**User Value**: One-tap offline generation of a clean, scannable A4 paper recovery sheet to lock inside a physical safe — completing the "NFC Card + Paper Sheet + Blind Cloud Relay" 3-layer disaster recovery architecture.

**Requirements**:
1. **Pure Offline PDF Generation (`:core-ui` / `:core-crypto` or shared generator)**:
   - Use Android built-in `android.graphics.pdf.PdfDocument` (zero extra PDF library bloat).
   - Design a clean, high-contrast black-and-white A4 sheet (`595 x 842 pt`) containing:
     - Header: `ZeroTrustSuite Emergency Recovery Kit` + App scope (`Authenticator` / `Secure Notes`) + Generation Date (UTC/local).
     - Non-sensitive Vault Identity: truncated `VaultId` fingerprint (first 12 hex chars) + configured relay URL (sanitized host/path, never printing `X-ZT-Relay-Key` unless user explicitly opts in via checkbox).
     - Sync Key Section: formatted monospace Sync Key + offline QR code (rendered with existing `zxing` or shared QR renderer; note `:secure-notes` can either share a lightweight QR renderer in `:core-ui` or reuse `zxing-core` cleanly without inflating APK size).
     - Recovery Checklist: step-by-step instructions for Android reinstall recovery, Shamir NFC card recovery reference box (handwritable card locations), and `zt_recovery_cli.py` offline recovery command.
2. **Security & Lifecycle**:
   - Accessible from `SyncBackupCenterScreen` ("导出纸质应急恢复单 (PDF)").
   - Strictly gated by `BiometricReAuthGate` (`ReAuthAction.EXPORT_EMERGENCY_KIT`) + clear physical-storage warning dialog.
   - Export via SAF `CreateDocument("application/pdf")` using ViewModel-scoped buffer; wipe `CharArray` sync key and PDF byte array immediately after writing, on cancel, on lock, or on `onCleared()`. Never write unencrypted PDFs to cache/Downloads directly.
3. **Tests**: Unit tests for Emergency Kit metadata formatting, payload redaction rules, QR/data encoding, and buffer wiping on lock.

---

### Wave 7: Silent Auto-Sync (Unlocked-Session Debounced) & Unsynced Status Badge

**User Value**: Automatic background-free multi-device sync when making edits, paired with a calm top-bar status indicator showing whether local changes are safely synced.

**Requirements**:
1. **Zero-Knowledge Security Boundary (CRITICAL)**:
   - Auto-sync MUST ONLY run while the vault is **actively unlocked in memory**.
   - Upon manual lock, auto-lock timeout, or `onCleared()`, immediately cancel any pending debounced sync coroutine job. NEVER store plaintext sync keys or unlocked DEKs for background `WorkManager` execution while locked.
2. **User Policy & Debounce Coordinator (`:core-sync` + ViewModel delegates)**:
   - User-selectable setting in `SyncBackupCenterScreen`:
     - `OFF` (manual only — default for maximum predictability)
     - `WIFI_ONLY` (auto-push only when active network is unmetered / Wi-Fi)
     - `ANY_NETWORK` (auto-push on Wi-Fi or cellular)
   - Track `hasPendingLocalChanges: Boolean` and `lastAutoSyncError: String?` (persisted flag so reopening the app still reminds the user if previous changes were not yet pushed).
   - After any vault mutation (add/edit/delete/restore), schedule a debounced sync (e.g., 15 seconds) that coalesces burst edits into a single safe two-way sync (pull + merge + push).
   - Backoff gracefully on repeated network errors (stop spamming retries; show subtle error indicator until user taps sync or makes a new change).
3. **UI Badge (`:authenticator` & `:secure-notes`)**:
   - On the existing top-bar sync/hub icon, show a small, non-intrusive Material `Badge`:
     - Syncing: subtle progress/spinning indicator
     - Unsynced local changes: small tonal/amber dot
     - Last auto-sync failed: small error dot
     - Cleanly synced: no dot (calm default)
4. **Tests**: Unit tests for debounce coalescing, cancellation on lock, network-policy gating (OFF / WIFI_ONLY / ANY_NETWORK), and error backoff.

---

### Wave 8: Self-Hosted Server Deployment Kit & Self-Destructing (Expiring) Secure Notes

**User Value**: Turn-key secure self-hosting templates for open-source users, plus automatic expiration for temporary secrets (one-time passwords, temporary SSH tokens, shared links) inside Secure Notes.

**Requirements**:
1. **Blind Relay Self-Hosting Kit (`server/deploy/` + `server/DEPLOY.md`)**:
   - `server/deploy/Dockerfile`: slim Python 3.12 non-root image, dedicated unprivileged user, `0700` storage volume, `HEALTHCHECK` against `/api/sync/health`, zero third-party pip packages.
   - `server/deploy/docker-compose.yml`: binds `127.0.0.1:8088` by default, read-only rootfs where possible, `no-new-privileges:true`, documented env vars (`ZT_STORAGE_DIR`, `ZT_RELAY_ADMISSION_KEY`, `ZT_TRUSTED_PROXIES`, `ZT_MAX_VAULTS`, `ZT_MAX_VAULT_BYTES`).
   - `server/deploy/zerotrust-relay.service`: hardened `systemd` unit template (`DynamicUser` or dedicated service user, `ProtectSystem=strict`, `PrivateTmp=true`, `NoNewPrivileges=true`).
   - `server/deploy/nginx-relay.conf.example`: HTTPS reverse proxy config with TLS 1.3, `client_max_body_size 16m`, `proxy_http_version 1.1`, `X-Forwarded-For` / `X-Real-IP`, security headers, placeholder domain `relay.example.com` only.
   - `server/DEPLOY.md`: clear step-by-step deployment, backup, SPKI pin extraction (`openssl`), and client `local.properties` wiring guide.
2. **Self-Destructing / Expiring Notes (`:secure-notes`)**:
   - Add backward-compatible field to `SecureNote`: `val expiresAt: Long = 0L` (`0L` = never expires).
   - Editor option (in `EditorMoreActionsSheet`): "定时自动销毁" with presets (`永不` / `1 小时` / `24 小时` / `7 天` / `30 天`).
   - Purge enforcement: on vault load, unlock, foreground resume, and before sync push/pull, automatically detect notes with `expiresAt in 1..now`, permanently remove them (bypassing trash so secrets cannot linger), and record their deletion tombstones so other devices also purge them on sync!
   - Visual indicator: display a subtle Material timer chip on note cards & editor (e.g., `23 小时后销毁`), respecting privacy masking if the note is also locked (do not reveal sensitive content; showing generic expiry indicator or hiding behind lock per privacy policy is documented and tested).
3. **Final Release Polish (End of Wave 8)**:
   - After all 8 waves + Phase 1 pass cleanly, bump `versionCode = 5`, `versionName = "3.1.0"` in `authenticator/build.gradle.kts`, `secure-notes/build.gradle.kts`, and `SyncNamespace.DEFAULT_USER_AGENT = "ZeroTrustSuite-Android/3.1.0"`.
   - Update `README.md` to summarize new v3.1.0 capabilities and `tools/` CLI + `server/DEPLOY.md`.
4. **Tests**: Unit tests for note expiry purge, tombstone propagation across sync, serialization backward compatibility, and Docker/config syntax sanity checks.
