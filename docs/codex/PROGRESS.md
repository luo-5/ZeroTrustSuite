# ZeroTrustSuite Codex Execution Progress & Handoff Log

> Update this file after completing each phase or wave so work can resume cleanly across sessions.
> Baseline commit before Codex start: `main` (`v3.0.1`, 150 Android JVM tests + 17 server tests, 0 Kotlin warnings, max `.kt` = 414 lines).

---

## Overall Checklist

- [ ] **Phase 1: Deep Bug-Hunt (`docs/codex/BUG_HUNT_CHECKLIST.md`)**
  - [ ] Target 1: Concurrency, Sync Merge & State Consistency
  - [ ] Target 2: Lifecycle, Lock Screen & Anti-Lockout Recovery Paths (incl. keyboard/window sweep)
  - [ ] Target 3: Malformed Inputs, Parsers, Codecs & NFC Robustness
  - [ ] Target 4: Relay Client & Server v4.1 Protocol Alignment
  - [ ] Target 5: Privacy Side-Channel & Memory Hygiene Audit
- [ ] **Phase 2 (P0 Features — `docs/codex/FEATURE_SPEC_v3.1.md`)**
  - [ ] Wave 1: Relay Node Health Probe & Multi-Node Profile Switching
  - [ ] Wave 2: Mainstream 2FA Importer (Aegis / 2FAS / Ente / URI) & Compatible Exporter
  - [ ] Wave 3: Authenticator Next-Code Preview, 30-Day Encrypted Trash & Lightweight Tag Filter
  - [ ] Wave 4: Secure Notes Encrypted Image Attachments & Cloud Version Diff Preview
- [ ] **Phase 3 (P1 Features — `docs/codex/FEATURE_SPEC_v3.1.md`)**
  - [ ] Wave 5: Standalone Offline Recovery CLI (`tools/zt_recovery_cli.py`) + Golden Vector Interop Tests
  - [ ] Wave 6: Printable Offline Emergency Kit (A4 PDF Generator)
  - [ ] Wave 7: Silent Auto-Sync (Unlocked-Session Debounced) & Unsynced Status Badge
  - [ ] Wave 8: Self-Hosted Server Deployment Kit, Self-Destructing Notes & `v3.1.0` Version Bump

---

## Bug-Hunt Ledger (Phase 1)

| ID | Severity | Module / File | Root Cause | Fix Summary | Regression Test | Commit |
| --- | --- | --- | --- | --- | --- | --- |
| *(to be filled by Codex)* | | | | | | |

---

## Wave Completion Log

| Wave | Commit SHA | Android Tests | Server / CLI Tests | Max `.kt` Lines | Kotlin Warnings | Notes / Follow-ups |
| --- | --- | --- | --- | --- | --- | --- |
| Baseline (`v3.0.1`) | `9ca1985` | 150/150 | 17/17 | 414 | 0 | Clean sanitized open-source baseline |
