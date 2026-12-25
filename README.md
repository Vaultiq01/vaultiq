<div align="center">
  <img src="https://vaultiq01.github.io/vaultiq-web/vaultiq-logo.png" alt="Vaultiq Logo" width="96" />
  <h1>Vaultiq Password Manager</h1>
  <p><strong>Zero-knowledge, offline-first password vault for Windows &amp; Android — with local Wi-Fi sync, Cold Key (USB + Paper Code) recovery, and Edge/Chrome autofill.</strong></p>
  <p>
    <a href="https://apps.microsoft.com/detail/9NCFDHTDB5V5"><img src="https://img.shields.io/badge/Microsoft%20Store-Download-6366F1?style=for-the-badge&logo=microsoft" alt="Microsoft Store" /></a>
    <a href="https://github.com/Vaultiq01/vaultiq/releases/latest"><img src="https://img.shields.io/github/v/release/Vaultiq01/vaultiq?style=for-the-badge&color=06B6D4" alt="Latest Release" /></a>
    <a href="https://github.com/Vaultiq01/vaultiq/actions/workflows/ci-and-codeql.yml"><img src="https://img.shields.io/github/actions/workflow/status/Vaultiq01/vaultiq/ci-and-codeql.yml?branch=main&style=for-the-badge&label=CI%20%26%20CodeQL" alt="CI & CodeQL" /></a>
    <a href="https://sonarcloud.io/summary/new_code?id=Vaultiq01_vaultiq"><img src="https://sonarcloud.io/api/project_badges/measure?project=Vaultiq01_vaultiq&metric=alert_status" alt="SonarCloud Quality Gate" /></a>
    <a href="https://vaultiq01.github.io/vaultiq-web/"><img src="https://img.shields.io/badge/Website-vaultiq01.github.io-10B981?style=for-the-badge" alt="Website" /></a>
  </p>
</div>

---

## Why Vaultiq?

Most modern password managers force you into cloud accounts, recurring subscriptions, or telemetry. **Vaultiq keeps 100% of your vault encrypted locally on your own devices:**

- **Argon2id + AES-256-GCM:** Master key derived locally with Argon2id; all entries stored inside a single authenticated encrypted file (`vault.pvalv`).
- **Vaultiq Cold Key (2-of-2 Recovery):** Turn any USB flash drive or USB-C OTG stick into a cold backup paired with a unique **120-bit CSPRNG Paper Code** (`XXXX-XXXX-...`). Neither piece alone can decrypt anything — recover your full vault even after a PC crash or fresh OS install.
- **Cloud-Free Local Wi-Fi Sync:** Two-way deterministic merge between Windows and Android directly over your local Wi-Fi using TLS-free custom AES-256-GCM authenticated by a one-time 6-digit PIN.
- **Windows Hello, Android Fingerprint & Google Authenticator 2FA:** Optional TOTP app lock gate with hashed single-use recovery codes, plus native Android Autofill (`AutofillService`).
- **Edge & Chrome Browser Extension (MV3):** Communicates strictly locally via Windows Named Pipe (`Vaultiq.NativeHost.exe`) only while your desktop vault is unlocked.
- **Cards, Notes, History & Breach Audit:** Encrypted logins, payment cards, secure notes, 1-click password history restore, screenshot protection (`SetWindowDisplayAffinity` / `FLAG_SECURE`), and opt-in HIBP `k-Anonymity` leak checks.

- **UI & Languages (v1.5.0):** Redesigned obsidian desktop sidebar + mobile UI, with automatic OS language detection across **11 European languages** (`sv`, `en`, `nl`, `de`, `fr`, `es`, `it`, `pt`, `pl`, `no`, `da`).

---

## Downloads (v1.5.0)

| Platform | Download |
| :--- | :--- |
| **Windows (Microsoft Store)** | [**Get Vaultiq Password Manager**](https://apps.microsoft.com/detail/9NCFDHTDB5V5) |
| **Windows Installer / Portable** | [**GitHub Releases (`Vaultiq-Setup.exe` / `win-x64.zip`)**](https://github.com/Vaultiq01/vaultiq/releases/latest) |
| **Android (APK)** | [**GitHub Releases (`Vaultiq-Android.apk`)**](https://github.com/Vaultiq01/vaultiq/releases/latest) |
| **Edge & Chrome Extension** | [**Edge Add-ons (1-Click Install)**](https://microsoftedge.microsoft.com/addons/detail/hpiogcdfnkfmgfficfnnofgnjhkljmie) • [**GitHub `.zip`**](https://github.com/Vaultiq01/vaultiq/releases/latest) |

### Browser Extension Setup (`Vaultiq-Chrome-Edge-Extension.zip`)
1. Download **`Vaultiq-Chrome-Edge-Extension.zip`** from the latest release and unzip it to a permanent folder.
2. Open `edge://extensions` or `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and pick that folder.
3. Copy the **32-character Extension ID**.
4. Open **Vaultiq** on Windows → **Settings → Browser Extension (Chrome & Edge)**, enable the local bridge, paste your ID, and click **Enable bridge**.

### Release SHA-256 Checksums (`v1.5.0`)

Verify downloaded binaries locally (e.g. `Get-FileHash <file> -Algorithm SHA256` on Windows or `sha256sum` on Linux/macOS):

| File | SHA-256 |
| :--- | :--- |
| `Vaultiq-Setup.exe` | `5bb89f9a01d04c76d11933baf8879554f566688229814edfe3b683992b668265` |
| `Vaultiq-Windows-win-x64.zip` | `378aa4b699416f9287da2002e157b206d15f9ccddb20f08a38402cf9edd521e3` |
| `Vaultiq-Android.apk` | `b5ec0820436a9c6502ca57ac9de4f8895c40589a0dd1e986af19cbaed31c96e4` |
| `Vaultiq-Chrome-Edge-Extension.zip` | `06087fcfe9798305bf66e11c2502e558a06a5dbf2e29477c0b97a27df444df40` |
| `Vaultiq-Password-Manager_1.5.0.0_x64.msix` | `b8cd916d2188cdc87c200a671044a317653e219b982cace5fb5e4f2fc4410ee3` |

---

## Auditing & Running Tests Locally

The entire cryptographic core (`src/PasswordVault.Core`), Windows/Android application (`src/PasswordVault.App`), Native Messaging host (`src/Vaultiq.NativeHost`), and MV3 browser extension (`extension/`) are included in this repository for public security inspection.

See **[SECURITY.md](SECURITY.md)** for the complete binary vault layout (`vault.pvalv`), `2-of-2` Cold Key split-key derivation, Named Pipe ACLs, and threat model.

```bash
# Run the cryptographic, Cold Key, TOTP, HIBP k-Anonymity, and Wi-Fi sync test suite:
dotnet test tests/PasswordVault.Core.Tests/PasswordVault.Core.Tests.csproj -c Release
```

---

## Links & License
- **Website & Support:** https://vaultiq01.github.io/vaultiq-web/
- **Security Architecture:** [SECURITY.md](SECURITY.md)
- **Privacy Policy:** https://vaultiq01.github.io/vaultiq-web/privacy.html
- **Feature Requests:** https://vaultiq01.github.io/vaultiq-web/feedback.html
- **License:** [Vaultiq Source-Available License v1.0](LICENSE) — free to inspect, audit, and use for personal, non-commercial purposes; companies and organizations interested in commercial use should [contact us via the website](https://vaultiq01.github.io/vaultiq-web/#support) to agree on a commercial license.
