# Security Architecture & Cryptography Specification

Vaultiq is an offline-first, local password manager for Windows and Android. No vault plaintext, master password, recovery code, or telemetry is ever transmitted to a remote server.

## 1. Cryptographic Primitives

| Component | Primitive | Implementation |
| :--- | :--- | :--- |
| **Master Key Derivation (KEK)** | Argon2id (v1.3) | `Org.BouncyCastle.Crypto.Generators.Argon2BytesGenerator` (`65536 KiB` RAM, `3` iterations, `4` lanes, 128-bit CSPRNG salt -> 256-bit key) |
| **Vault Encryption (DEK)** | AES-256-GCM | `.NET System.Security.Cryptography.AesGcm` (256-bit random DEK, 96-bit CSPRNG nonce per save, 128-bit authentication tag) |
| **CSPRNG** | OS CSPRNG | `System.Security.Cryptography.RandomNumberGenerator` |
| **Memory Hygiene** | Zeroization | `CryptographicOperations.ZeroMemory` on derived keys, unwrapped DEKs, and serialized plaintext buffers |
| **TOTP (2FA)** | RFC 6238 | HMAC-SHA1 / SHA256 / SHA512; app-unlock backup codes stored strictly as salted SHA-256 hashes |

## 2. Binary Vault Format (`vault.pvalv`)

All vault items (logins, cards, secure notes, TOTP secrets, and metadata) are serialized into a single JSON document and encrypted under a random 32-byte **Data Encryption Key (DEK)**. Changing the master password re-wraps the DEK under a new Argon2id salt and KEK without re-keying the underlying DEK unnecessarily, while every vault save generates a fresh 12-byte payload nonce.

```text
Offset  Size  Field
------  ----  -------------------------------------------------------------
0       8     Magic ("PVALV1\0\0")
8       2     FormatVersion (uint16 LE = 1)
10      4     Argon2id MemoryKiB (int32 LE, default 65536)
14      4     Argon2id Iterations (int32 LE, default 3)
18      4     Argon2id Parallelism (int32 LE, default 4)
22      16    Argon2id Salt (16 bytes CSPRNG)
              [Bytes 0..38 form the AAD for WrappedDek]
38      12    KEK Nonce (12 bytes CSPRNG)
50      48    Wrapped DEK (32-byte DEK + 16-byte AES-256-GCM tag)
98      12    Payload Nonce (12 bytes CSPRNG)
              [Bytes 0..110 form the AAD for the encrypted vault payload]
110     N+16  AES-256-GCM Ciphertext + 16-byte Tag
```

Because the header bytes are bound as **Additional Authenticated Data (AAD)**, tampering with any header field (including KDF parameters, salt, or wrapped DEK) causes `AesGcm.Decrypt` authentication failure before any JSON parsing occurs.

## 3. Vaultiq Cold Key (`2-of-2` Split-Key Recovery, `.vaultiq-cold`)

Cold Key backups split key material across two independent physical factors:
1. **USB Recovery File (`.vaultiq-cold`)** — contains a fresh 32-byte CSPRNG `UsbSecret` and 16-byte `Salt` inside an 82-byte AAD-authenticated header.
2. **Offline Paper Code** — a 24-character code (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`) drawn via `RandomNumberGenerator.GetInt32(32)` from an unambiguous 32-character alphabet (`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`), yielding **120 bits of entropy**. The Paper Code is never written to the USB file.

Deriving the decryption key requires **both** the 32-byte `UsbSecret` and the normalized Paper Code fed through Argon2id. Possessing only the USB drive or only the handwritten Paper Code reveals zero information about the vault.

## 4. Platform Biometrics & Screen Protection

- **Windows:** Unwrapped DEK is protected via `Windows.Security.Credentials.UI.UserConsentVerifier` (Windows Hello) + current-user DPAPI (`ProtectedData.Protect` with `DataProtectionScope.CurrentUser`). Screen capture protection uses Win32 `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`.
- **Android:** DEK is wrapped by a hardware-backed AES-256-GCM key inside `AndroidKeyStore` (`SetUserAuthenticationRequired(true)`), unlocked exclusively via `AndroidX.Biometric.BiometricPrompt` (`CryptoObject`). Key invalidation on new biometric enrollment falls back cleanly to the master password. Windows use `WindowManagerFlags.Secure`.

## 5. Local Browser Bridge & Local Wi-Fi Sync

- **Browser Extension Bridge (Windows):** Chrome/Edge communicates with `Vaultiq.NativeHost.exe` over Native Messaging (`stdio`), which forwards length-prefixed frames over a local Named Pipe (`VaultiqNativeBridge_v1`). The Named Pipe ACL (`PipeSecurity`) restricts access strictly to the current Windows user SID (`WindowsIdentity.GetCurrent().User`), and requests are rejected whenever the desktop vault is locked.
- **Local Wi-Fi Sync:** Peer-to-peer TCP transport over LAN authenticated and encrypted with AES-256-GCM using a key derived from a one-time 6-digit pairing PIN + per-session salt. Existing vaults refuse Wi-Fi sync/host operations while locked.
- **Optional Breach Check (HIBP `k-Anonymity`):** Opt-in only. Sends only the first 5 hex characters of a SHA-1 password hash to `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`. Full hashes and passwords never leave the device.

## 6. Reporting a Vulnerability

If you discover a security issue, please report it privately to **`vaultiq01@outlook.com`** with reproduction steps before public disclosure.
