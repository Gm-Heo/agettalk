# Release Checklist (G5)

Every item must have a link to evidence (test logs or signature verification output) before it is checked. A platform that was not run is not recorded as passed.

## Blocking conditions (if any applies, public release is prohibited)
- [ ] Authentication bypass, unauthorized remote execution, device revocation bypass, path traversal, forged update execution — no known unresolved issues
- [ ] All MUST items in SECURITY_REQUIREMENTS pass their tests
- [ ] Threat model + authentication/authorization/update paths: **independent security review** completed
- [ ] DB encryption (ADR-0004) implemented and verified
- [ ] `cargo audit`, `cargo deny`, `flutter pub outdated` reviewed — no unresolved critical vulnerabilities
- [ ] Secret scan (gitleaks, etc.) passes; confirm no release private key is stored in the repository

## Build artifacts
- [ ] Release files are newly built with the dedicated release build. Files left in `target` after `cargo test` may contain `test-hooks`, so they **are not shipped.**
- [ ] Confirm that the output of `cargo tree -p bridge-daemon -e normal,build,features` does not contain `test-hooks`, then copy the built file immediately and record its SHA-256
- [ ] Run the Kotlin integration tests with the file of the same hash and confirm all 9 were executed and passed (skipped tests do not count as passed)
- [ ] G4 external access test is run with an executable in a folder that other local users cannot modify

## Platforms (each verified by actual execution)
| Platform | Build | Install | Signature | Security test |
|---|---|---|---|---|
| Windows x64 | [ ] | [ ] MSI/EXE | [ ] Authenticode | [ ] |
| macOS arm64 | [ ] | [ ] DMG/PKG | [ ] Developer ID + Notarization | [ ] |
| macOS x64 | [ ] | [ ] | [ ] | [ ] |
| Linux x64 (headless, systemd user) | [ ] | [ ] deb/rpm/tar | [ ] signature | [ ] |
| Android | [ ] | [ ] | [ ] Play signing | [ ] hardware-key mTLS |
| iOS | [ ] | [ ] | [ ] | [ ] Secure Enclave mTLS |

## Update
- [ ] Ed25519 manifest signing key is kept offline; only the public key is in the app
- [ ] Downgrade/replay/expiry/tampering tests pass
- [ ] No automatic shutdown during active work
