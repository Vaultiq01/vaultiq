# Privacy Policy for Vaultiq / Integritetspolicy för Vaultiq

*Effective date / Gäller från: 2026-12-15*

---

## English

**Vaultiq** is an offline-first, zero-knowledge password manager. Your privacy is fundamental to how the software is designed.

### 1. Data Collection
Vaultiq **does not** collect, transmit, store, sell, or share any personal data, passwords, 2FA secrets, usage analytics, telemetry, crash logs, or device identifiers to the developer or any third party.

### 2. Local Storage & Encryption
* All vault entries (titles, usernames, passwords, URLs, categories, tags, notes, password history, and 2FA/TOTP secrets) are stored **exclusively on your own device** inside a single encrypted database file (`vault.pvalv`).
* Vault data is encrypted with **AES-256-GCM** using a key derived from your master password via **Argon2id**. Your master password is never saved in plaintext or encrypted form anywhere.

### 3. Biometrics & Android Autofill
* **Windows Hello & Android Fingerprint:** Biometric authentication uses your operating system's local security mechanisms (Windows Hello + DPAPI / Android Keystore + `BiometricPrompt`) solely on your device to unlock the local database key. No biometric data ever leaves your device or is accessible to Vaultiq.
* **Android Autofill:** When enabled by you in Android system settings, Vaultiq only reads the target app package name or web domain locally on-device to suggest matching credentials while unlocked.

### 4. Local Wi-Fi Sync
* When you explicitly start **Local Wi-Fi Sync**, Vaultiq transfers encrypted vault data directly between your devices over your local Wi-Fi network using **AES-256-GCM** authenticated by a one-time 6-digit pairing PIN. No cloud server is used.

### 5. Contact
If you have questions regarding this Privacy Policy, please contact the publisher via the support link listed on the store listing.

---

## Svenska

**Vaultiq** är en lokal lösenordshanterare byggd enligt *zero-knowledge*-principen. Din integritet är grunden i hela programvaran.

### 1. Insamling av data
Vaultiq **samlar aldrig in**, skickar, lagrar, säljer eller delar några personuppgifter, lösenord, 2FA-hemligheter, analysdata, telemetri eller enhets-ID:n till utvecklaren eller tredje part.

### 2. Lokal lagring & kryptering
* Allt innehåll i valvet (titlar, användarnamn, lösenord, webbadresser, kategorier, taggar, anteckningar, lösenordshistorik och 2FA/TOTP-hemligheter) lagras **uteslutande lokalt på din egen enhet** i en krypterad databasfil (`vault.pvalv`).
* Data krypteras med **AES-256-GCM** och en nyckel härledd från ditt huvudlösenord via **Argon2id**. Ditt huvudlösenord sparas aldrig någonstans.

### 3. Biometri & Android Autofyll
* **Windows Hello & Fingeravtryck:** Biometrisk upplåsning använder operativsystemets lokala säkerhetsfunktioner (Windows Hello + DPAPI / Android Keystore + `BiometricPrompt`) på din enhet. Ingen biometrisk data lämnar någonsin enheten.
* **Android Autofyll:** Om du aktiverar autofyll i Androids inställningar läser appen endast domän/app-ID lokalt på enheten för att föreslå matchande konton när valvet är upplåst.

### 4. Lokal Wi-Fi-synk
* När du själv startar **Lokalt Wi-Fi-synk** skickas data direkt mellan dina enheter över ditt lokala Wi-Fi-nätverk, krypterat med **AES-256-GCM** och skyddat av en engångs-PIN. Ingen molnserver används.
