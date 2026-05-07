# Secure Password Manager with End-to-End Encryption (PyQt5)

A graduation-level **Python desktop password manager** with:

- **Master password authentication** (first-run setup + subsequent unlock)
- **PBKDF2 key derivation** with per-vault salt (master password is never stored)
- **AES-256-GCM encryption** for all saved passwords
- **Local-only SQLite vault**
- **Vault CRUD** (add/edit/delete/search/filter) + **show/reveal** + **copy with auto-clear**
- **Password generator** with options + **entropy score**
- **Strength checks**, **weak alerts**, **auto-lock after inactivity**, **3-attempt lockout**
- **Offline breach detection** (Zero-internet) using `common_passwords.txt`
- **Secure clipboard management** (auto-clear secrets after copy)
- **Encrypted backup export/import**
- **Usage statistics**, **last modified**, **duplicate password detection** (via keyed fingerprint)

## Install dependencies

Open PowerShell in the project folder and run:

```bash
python -m pip install -r requirements.txt
```

## Run the project

```bash
python main.py
```

On first launch, you will be asked to create a **Master Password**. On later launches, you must unlock with it.

## How encryption works (high level)

1. **First launch**
   - The app generates a random **salt**.
   - It derives keys from your master password using **PBKDF2-HMAC-SHA256**.
   - It stores:
     - `master_salt_b64` (salt)
     - `master_verifier` (an encrypted fixed token, used to verify the password later)
   - The master password itself is **never stored**.

2. **Unlock**
   - The app reads the stored salt.
   - It re-derives the keys using PBKDF2.
   - It decrypts the verifier token; if it matches, login succeeds.

3. **Vault entries**
   - Each password is encrypted with **AES-256-GCM** using a random **nonce** per entry.
   - Only the encrypted password + nonce are stored in SQLite.
   - Decryption happens only after successful unlock (and only when needed).

4. **Duplicate detection**
   - The app stores a **keyed HMAC fingerprint** of the plaintext password (computed after unlock).
   - This lets the app detect duplicates without storing plaintext passwords.

## Security Implementation

- **Master password protection**: the app derives encryption keys from your master password using **PBKDF2-HMAC-SHA256** with a per-vault random **salt**.
- **Vault encryption at rest**: all stored passwords are encrypted using **AES-256-GCM** with a fresh random **nonce per entry**.
- **Offline breach detection**: the app checks the typed password locally against `common_passwords.txt` (no network calls).

## Database location (Windows)

The SQLite database is stored per-user under:

- `%APPDATA%\\SecurePasswordManager\\vault.db`

## Breach detection (offline)

The file `common_passwords.txt` is loaded locally.

- Lines can be **plaintext** passwords (demo-friendly), or **SHA1 hashes** (40 hex chars).
- At runtime, the app checks whether `SHA1(password)` exists in the loaded set.

Replace this file with a larger dataset if desired.

## How to test all features

1. **Master password setup**
   - First run should ask to create it.
2. **Login**
   - Enter wrong password 3 times → app locks login briefly.
3. **Add/edit/delete**
   - Add entries with different categories, edit them, delete one.
4. **Search & filter**
   - Use the search box and category dropdown in the Vault page.
5. **Reveal & copy**
   - Select an entry → Reveal, and Copy Password.
   - Clipboard should auto-clear after **30 seconds** for security.
6. **Inactivity auto-lock**
   - Leave the app idle until it locks (default 5 minutes; configurable).
7. **Generator**
   - Toggle options and verify entropy label changes; copy generated password.
8. **Breach alert**
   - Add an entry using `password` or `123456` (present in demo list) → warning should appear.
9. **Backup**
   - Export backup in Settings, then import it to restore/merge entries.
10. **Stats & duplicates**
   - Copy/reveal passwords a few times → Dashboard usage increases.
   - Save the same password for multiple entries → duplicates count increases.

## Project structure

- `main.py` – app entrypoint
- `gui.py` – PyQt5 UI + wiring
- `crypto.py` – PBKDF2 + AES-GCM + fingerprint/verifier
- `database.py` – SQLite schema + queries
- `password_tools.py` – generator, strength checker, entropy
- `security.py` – lockout + breach utilities
- `utils.py` – helpers (paths, base64, timestamps)
- `common_passwords.txt` – offline breach list (demo)
- `requirements.txt` – dependencies

