# ZeroTrustSuite Codex Execution Progress & Handoff Log

> Update this file after completing each phase or wave so work can resume cleanly across sessions.
> Baseline commit before Codex start: `main` (`v3.0.1`, 150 Android JVM tests + 17 server tests, 0 Kotlin warnings, max `.kt` = 414 lines).

---

## Overall Checklist

- [x] **Phase 1: Deep Bug-Hunt (`docs/codex/BUG_HUNT_CHECKLIST.md`)**
  - [x] Target 1: Concurrency, Sync Merge & State Consistency
  - [x] Target 2: Lifecycle, Lock Screen & Anti-Lockout Recovery Paths (incl. keyboard/window sweep)
  - [x] Target 3: Malformed Inputs, Parsers, Codecs & NFC Robustness
  - [x] Target 4: Relay Client & Server v4.1 Protocol Alignment
  - [x] Target 5: Privacy Side-Channel & Memory Hygiene Audit
- [x] **Phase 2 (P0 Features — `docs/codex/FEATURE_SPEC_v3.1.md`)**
  - [x] Wave 1: Relay Node Health Probe & Multi-Node Profile Switching
  - [x] Wave 2: Mainstream 2FA Importer (Aegis / 2FAS / Ente / URI) & Compatible Exporter
  - [x] Wave 3: Authenticator Next-Code Preview, 30-Day Encrypted Trash & Lightweight Tag Filter
  - [x] Wave 4: Secure Notes Encrypted Image Attachments & Cloud Version Diff Preview
- [x] **Phase 3 (P1 Features — `docs/codex/FEATURE_SPEC_v3.1.md`)**
  - [x] Wave 5: Standalone Offline Recovery CLI (`tools/zt_recovery_cli.py`) + Golden Vector Interop Tests
  - [x] Wave 6: Printable Offline Emergency Kit (A4 PDF Generator)
  - [x] Wave 7: Silent Auto-Sync (Unlocked-Session Debounced) & Unsynced Status Badge
  - [x] Wave 8: Self-Hosted Server Deployment Kit, Self-Destructing Notes & `v3.1.0` Version Bump

---

## Bug-Hunt Ledger (Phase 1)

The five targets above cover the specified functional regressions, compatibility fixtures and defensive requirements using JVM, mock and loopback tests. No production endpoint or physical tag was used. This work excludes offensive testing and independent vulnerability research.

Device verification remains open for Android Keystore invalidation and biometric re-enrollment, rotation and process death during SAF and NFC workflows, keyboard behavior and window flags, clipboard timeout, real NTAG capacity and the minified apps on hardware.

| ID | Severity | Module / File | Root Cause | Fix Summary | Regression Test | Commit |
| --- | --- | --- | --- | --- | --- | --- |
| P1-01 | High | AccountStorage / PullMergePlanner | Stale QR rows, deduplication and edits could reduce an HOTP counter. A locally advanced counter did not trigger upload. | Preserve the maximum per matching HOTP configuration and include local-only changes in upload decisions. | hotpProgressSurvivesDeduplicationStaleEditsAndQrImport, localHotpAheadRequiresUploadAndLegacyMarkersRemainRecognized | `911e46f74600` |
| P1-02 | High | AccountMergeCommit / AuthSyncCoordinator | A stale plan or failed snapshot could still replace newer data. Deletion metadata changed before undo captured it. | Compare the planned state under the vault mutex, require the snapshot and write the vault before updating markers. | failedSnapshotStopsMergeBeforeChangingVaultOrTombstones, stalePlanDoesNotUndoLocalEditsAndUndoRestoresPreMergeTombstones | `911e46f74600` |
| P1-03 | High | PullMergePlanner / ConflictResolutionScreen | A remote-only deletion could be silently re-uploaded by a device with a live row. | Match old and hashed markers. Ask the user to keep or remove the row during two-way sync. Historical imports never retire a live local row implicitly. | remoteDeletionRequiresConfirmationAndIsReversible | `911e46f74600` |
| P1-04 | High | NotesMergePlanner | Deletion filtering discarded concurrent edits. | Retire the deleted ID. Preserve changes from a known baseline in a deterministic conflict copy even when timestamps tie. | deletionRetiresOriginalIdButPreservesConcurrentChanges | `911e46f74600` |
| P1-05 | High | NotesBackupImportProcessor / NotesSyncCoordinator | Remote deletions depended on a later push. An empty local list could be replaced with an older list. | Persist markers after the snapshot and successful local write. Use the latest list even when empty. | mergeKeepsTombstonesEvenWhenCloudWriteIsStillPending | `911e46f74600` |
| P1-06 | High | SyncOperation / both sync delegates | Work could outlive a lock or a key or endpoint change. Exceptions could leave busy state set. | Cancel obsolete operations, clear outstanding choices and guard result publication. | changingSessionCancelsInFlightSyncAndAllowsFreshWork, snapshotFailureStopsBusyStateAndDoesNotPreventRetry | `911e46f74600` |
| P1-07 | High | RollbackStateStore / VersionedBlindRelaySync | Two relays shared one watermark. A second equal sequence could replace the accepted hash. | Bind legacy state to the original normalized endpoint, scope other nodes separately and keep the first accepted hash. | relaySwitchSeparatesWatermarksAndAdoptsOriginalKeys, concurrentEqualSequenceCommitKeepsFirstAcceptedHash, failedPushDoesNotAdvanceSequenceOrReplaceLastHash | `911e46f74600` |
| P1-08 | High | Both vault repositories and disk stores | A pending read, queued unlock or undo could repopulate a locked session. | Recheck session generation, lock and cache ownership at publication. Close unused session keys. | lockWhileReadingDoesNotRepopulateCacheOrUndoLock, lockingDuringKeyReadOrUndoLeavesSessionEmptyAndVaultIntact | `911e46f74600` |
| P1-09 | High | Both vault repositories | Failed writes could publish cache changes or clear the strong binding during recovery. | Delay metadata and cache changes until persistence succeeds. On recovery failure retain lock and original settings. | failedVaultWriteKeepsOldCacheTombstonesAndRecoverySettings, failedRecoveryKeepsLockAndPreviousDeletionState | `911e46f74600` |
| P1-10 | High | KeystoreBlobStore | Key invalidation and unavailable hardware could follow the corruption quarantine path. | Classify key access failures separately and keep the original encrypted file in place. | unavailableKeyLeavesHealthyFileInPlaceWithoutCorruptionCopies | `911e46f74600` |
| P1-11 | High | AuthSecurityPreferences / NotesPreferences / lock UI | Stored startup lock depended on current credential availability. | Honor the stored setting after recreation and direct the user to authenticated recovery. | startupLockSurvivesRecreationRegardlessOfCredentialAvailability in both apps | `911e46f74600` |
| P1-12 | High | SyncKeyStore / locked recovery | Unsaved generated keys could be reported as active. Concurrent first access could create multiple keys. | Serialize creation across stores, surface failed writes, wipe uncommitted buffers and stop a failed key replacement. | unsavedKeyIsNeverReportedAsCreatedOrRotated, concurrentFirstUseCreatesOneKeyAcrossStores | `911e46f74600` |
| P1-13 | Medium | Compose inputs and secondary windows | Relay and other secret inputs lacked password keyboard options. Secondary windows did not all apply hardening. | Set password or numeric password mode with corrections disabled. Harden dialog and sheet content. Route destructive restore and plaintext export actions through reauthentication. | SensitiveUiContractTest | `911e46f74600` |
| P1-14 | Medium | GoogleMigrationParser | Invalid percent escapes could throw. Truncated messages could return partial batches. | Reject incomplete records, invalid encodings and out-of-range fields consistently. | migrationRejectsBrokenEncodingAndIncompleteRecordsWithoutPartialImports | `911e46f74600` |
| P1-15 | Medium | OtpUriParser / TotpGenerator | Whitespace normalization differed by entry point and unsupported algorithms defaulted to SHA1. Invalid display widths were inconsistent. | Unify Base32 normalization, reject unsupported algorithms and use a six-digit fallback for bad widths. | unicodeLabelsAndWrappedSecretsPreservePeriodAndAlgorithm, unsupportedDisplayWidthUsesSixDigitFallback | `911e46f74600` |
| P1-16 | Medium | Argon2Kdf / EnvelopeV3Parsing | Generic KDF parameters and JSON depth had no matching input bounds. | Check supported ranges before allocating and count unquoted delimiters before parsing. | invalidParametersAreRejectedBeforeDerivation, envelopeDepthCountsOnlyUnquotedDelimiters | `911e46f74600` |
| P1-17 | Medium | NfcCompactVaultCodec | The estimate accepted a card too small for the minimum slice. | Use the same minimum in the encoder and the estimate. | estimatedPayloadHonorsShortAndLongNdefOverheadAndMinimumSliceSize | `911e46f74600` |
| P1-18 | Medium | RelayApiClient / RelayHttpTransport | HTTP errors could reflect server text and an incomplete version list could look like an empty vault. | Use local messages, close failed responses, distinguish 404 cases and require a complete list. | RelayStatusTest | `911e46f74600` |
| P1-19 | High | Relay index and version storage | Stale indexes could retain incomplete records and early pruning could lose history when a write failed. | Reconcile the index with file metadata, skip incomplete records, order numeric suffixes and defer pruning until successful writes. | test_index_reconciles_partial_files_and_interrupted_updates, test_version_write_failure_preserves_prior_history | `911e46f74600` |
| P1-20 | Medium | NotePrivacyPolicy / board | Locked rows retained pin, color or ordering hints. | Use neutral cards and a stable order independent of private content. Clear filters on lock. | lockedRowsHaveStablePositionAcrossSortModesAndHidePinAndColor | `911e46f74600` |
| P1-21 | Medium | TotpGenerator / clipboard / ViewModels | Thread-local MAC entries, clipboard digests and pending export state could survive session cleanup. | Clear all worker caches, discard pending exports and wipe owned buffers during lock and teardown. Extend log stripping in release. | clearCacheReleasesMacStateAcrossWorkerThreads, clearingPendingExportsWipesReplacedAndCurrentPassphrases, SensitiveUiContractTest | `911e46f74600` |

---

## Wave Completion Log

| Wave | Commit SHA | Android Tests | Server / CLI Tests | Max `.kt` Lines | Kotlin Warnings | Notes / Follow-ups |
| --- | --- | --- | --- | --- | --- | --- |
| Baseline (`v3.0.1`) | `adbee69b42cc` | 150/150 | 17/17 | 414 | 0 | Clean sanitized open-source baseline |
| Phase 1 | `911e46f74600` | 190/190 | 19/19 | 416 | 0 | P1-01 to P1-21. Both R8 builds in placeholder relay mode. Hardware checks listed above. |
| Wave 1 | `5c579f2a89eb` | 198/198 | 20/20 | 416 | 0 | Read-only health and admission probe, five encrypted profiles, legacy adoption and relay-scoped watermarks. Verify device TLS and credential prompts. |
| Wave 2 | `f564b9678b55` | 206/206 | 20/20 | 416 | 0 | Offline import with snapshots and guarded URI export. Aegis and 2FAS interop also checked with independent synthetic files. Verify SAF and rotation on device. |
| Wave 3 | `ef74b321f143` | 216/216 | 20/20 | 416 | 0 | Masked next code in the last five seconds, tag filtering, encrypted 30-day trash and undo. Tested permanent markers, rename and merge order. Check snackbar and tick suspension on device. |
| Wave 4 | `f4f4472fc7c8` | 228/228 | 20/20 | 416 | 0 | In-vault images with bounded import and private previews. Read-only version diff, hash-bound reauthentication and snapshot-backed merge. Check image orientation, zoom, lock disposal and SAF on device. |
| Wave 5 | `80a5798c325f` | 228/228 | 20/20 + 21/21 | 416 | 0 | Standalone recovery CLI and CI. Exact Android fixtures, both relay namespaces on loopback, hidden terminal input, minimum and installed crypto packages verified on Linux. Check Windows and macOS terminal permissions manually. |
| Wave 6 | `2823bae7fbfe` | 236/236 | 20/20 + 21/21 | 416 | 0 | Gated SAF export of A4 recovery kits. Verified in-memory wipe on lock, output failure and completion. Read back 12 synthetic full-page QR renderings on JVM. Check Android PDF, paper scans and rotation on device. |
| Wave 7 | `62c76075912a` | 251/251 | 20/20 + 21/21 | 416 | 0 | Foreground-only 15 s coalescing and persisted pending/error badges in both apps. Tested policy, cancellation, retry, concurrent edits, undo, ordering, pins and legacy first sync on loopback. Verify network handoff and lifecycle on device. |
| Wave 8 | `29b4a48fbeeb` | 275/275 | 26/26 + 23/23 | 414 | 0 | Non-root deployment kit, timed notes, expiry propagation, protected undo and document transfers. Verified configuration syntax, local TLS 1.3, Android to CLI expiry and both release APKs. Stage real hosting and test device clocks before rollout. |

## v3.1.0 release validation

Both Android apps use version code 5 and the sync client identifies as `ZeroTrustSuite-Android/3.1.0`. All three gates passed on the Wave 8 tree before and after the version change. A fresh local checkout used the project Gradle settings, the cached dependencies and no prior build output. Some cold starts reported an early Kotlin daemon exit followed by an automatic retry. A separate clean checkout with project defaults passed without a retry. For the final workspace pass we also ran the compiler in-process through a temporary local Gradle setting. Both accepted builds completed without Kotlin compiler warnings or errors.

- **324 tests passed**. Android JVM 275 (44 crypto, 48 sync, 21 UI, 83 authenticator, 79 notes), Python relay 26, recovery CLI 23. No skips. Repeated runs and supplemental checks are excluded from the total.
- Both applications assembled with R8 and resource shrinking. Verified the signed APKs, version metadata, manifest, release cleartext policy, R8 configuration and legacy Keystore alias literals. The five original compatibility suites retain all baseline cases.
- Both static checks passed. The maximum across 238 Kotlin files is 414 lines in `AuthSyncCoordinator.kt` and `Wave6CryptoRedTeamFixTest.kt`. No production UI emojis, forbidden tracked artifacts or irreversible NFC writes.
- Used JDK 17, Android SDK 35, Python 3.13 and the placeholder relay. With no production keystore supplied the builds use the project's debug signing fallback. The build reports debug signing, Gradle deprecations and native libraries packaged as supplied. The 12 packaged libraries had no DWARF debug sections or full symbol tables. Use the matching production signing identity and private configuration before a real upgrade.
- Supplemental local checks covered two JVM clients exchanging two versions in each namespace, the new User-Agent on 16 requests, HTTP cancellation, synthetic Aegis and 2FAS imports, and Android V3 backups read by the CLI with tags, trash, images and timed deletion. The CLI suite also passed on its minimum crypto dependencies. All 12 synthetic JVM recovery sheet QR renderings decoded successfully.
- Verified Dockerfile parsing, Compose configuration, the systemd unit and a non-root TLS 1.3 Nginx and relay pair on loopback. No Docker daemon or live systemd service was used.

### Manual acceptance still required

1. On dedicated test devices, exercise same-signature upgrades, invalidated Keystore keys, biometric re-enrollment, PIN fallback and offline recovery. Check keyboard settings, overlays, screen capture and clipboard expiry.
2. Exercise rotation, process death, lock and cancellation around SAF, NFC and image picking. Verify actual NTAG capacity, reversible protection and shard recovery. Test bitmap disposal under memory pressure and scan a printed Android A4 kit.
3. Check foreground and Wi-Fi transitions, countdown suspension and sync conflicts on two devices with test data. Check expiry while offline and across device clock changes. Upgrade every client before using expiry. Prior exports and retained server history are independent copies.
4. Verify terminal behavior on macOS and Windows and test Docker, systemd, backup recovery, TLS and signing in an isolated staging setup.
