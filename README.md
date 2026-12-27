# null <img src="https://sorrynpctim.github.io/img/null.jpg" width="42" align="absmiddle" alt="null">

Local file encryption for the Flipper Zero

Encrypt files directly on your Flipper and recover them on a computer using the standalone web app. No accounts, uploads or internet connection required.

## Getting started

### 1. Install the tools

- Install [Python 3](https://www.python.org/downloads/) (Python 3.11 or newer recommended)
- Install [qFlipper](https://update.flipperzero.one/) for transferring the app to your Flipper

You do not need to modify or replace your firmware to install Null.

### 2. Download the matching SDK

Connect your Flipper via USB and open qFlipper to check its installed firmware version.

**The SDK must match the firmware running on your Flipper, including its version and firmware fork.** An app built against official firmware may not run on Momentum or another custom firmware. Do not use the latest SDK unless it matches your installed firmware.

- **Official firmware:** Find your version on the [official firmware download server](https://update.flipperzero.one/builds/firmware/), then download the `flipper-z-f7-sdk-<version>.zip` file. For example, if you are running official 1.5.1, download the [1.5.1 SDK](https://update.flipperzero.one/builds/firmware/1.5.1/flipper-z-f7-sdk-1.5.1.zip)
- **Custom firmware:** Download the SDK for your exact build from your firmware provider, or use the SDK generated from your own firmware source

Save the SDK ZIP in your Downloads folder and rename it to `flipper-sdk.zip`. Do not extract it.

### 3. Download Null

1. At the top of this GitHub repository, click **Code → Download ZIP**
2. Extract the Null ZIP into your Downloads folder
3. You should now have a folder called `null-main` containing a `flipper` folder

### 4. Build the app

Open Terminal on macOS or Linux and run these commands in order:

```bash
cd "$HOME/Downloads/null-main/flipper"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade ufbt
export UFBT_HOME="$HOME/.ufbt-null"
ufbt update --hw-target f7 --local="$HOME/Downloads/flipper-sdk.zip"
ufbt
```

If the extracted folder has a different name or location, adjust the first command.

On Windows, open PowerShell and run the equivalent commands (not tested):

```powershell
cd "$HOME\Downloads\null-main\flipper"
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade ufbt
$env:UFBT_HOME = "$HOME\.ufbt-null"
.\.venv\Scripts\ufbt.exe update --hw-target f7 --local="$HOME\Downloads\flipper-sdk.zip"
.\.venv\Scripts\ufbt.exe
```

The first build may take a few minutes while uFBT downloads its compiler toolchain. When it finishes, you will find `null.fap` inside the `flipper/dist/` folder.

Null has been tested on official firmware 1.5.1 and a modified Momentum build. See [BUILD.md](flipper/BUILD.md) for build details and tests.

### 5. Install and open Null

1. Open qFlipper with your Flipper connected via USB
2. Open the file manager and navigate to `SD Card/apps/Tools/`
3. Copy `null.fap` from the `flipper/dist/` folder into that directory
4. On your Flipper, open **Apps → Tools → Null**
5. Select **Create passphrase** or **Import recovery key** if you already have one
6. Back up your recovery file before encrypting anything important

Use a strong passphrase of 12 to 64 characters. Letters, numbers, spaces and underscores are supported. Several randomly chosen words work well.

**The wait of around two minutes is per session, not per file.** Creating or unlocking your private key takes around two minutes on the Flipper. We keep 600,000 password derivation iterations to make offline password guessing more expensive, despite the Flipper's limited processing power.

- Once unlocked, you can decrypt as many files as you like without entering your passphrase or waiting another two minutes
- Exiting Null or leaving it inactive for five minutes wipes the private key from RAM. The next decryption requires another unlock, which takes around two minutes
- Encryption is almost instant as it doesn't require unlocking the private key

### Encrypt and decrypt

- **Encrypt file:** select a file and confirm. No passphrase is required
- **Decrypt file:** select a `.null` file and enter your passphrase if the key is locked
- **Keys:** export your keys or view your public key fingerprint

For example:

```text
example.nfc  →  example.null  →  example.nfc
             encrypt          decrypt
```

Null restores the original filename, extension and contents. Files are replaced only after the new file has been written and verified. Existing destination files are never overwritten. If a collision occurs, move the existing file before trying again.

The current limit is 16 MiB per file. Files are processed in 4 KiB chunks, so the entire file does not need to fit in the Flipper's RAM.

## Recovery and the web app

On the Flipper, open **Keys → Export keys**. Copy the exported files from:

```text
SD Card/null-export/
├── null.key
└── null.pub
```

| File | Purpose |
| --- | --- |
| `null.key` | Encrypted private key and its public key. Required for recovery, together with your passphrase |
| `null.pub` | Public encryption key. Cannot decrypt files |
| `*.null` | Encrypted file |

Keep your recovery file somewhere separate from the Flipper. Without it and the correct passphrase (or another copy of the private key), your files cannot be recovered.

The Flipper stores its working keys in `SD Card/apps_data/null/`. Do not delete this folder when exporting your keys.

### Using the web app

[Open the web app](https://sorrynpct.im/null/)

1. Open the web app in a current Chrome or Edge browser, or download the HTML file to use it offline
2. Select **Import recovery file**, then choose your exported `null.key`
3. Enter your passphrase
4. Select **Decrypt**, choose a `.null` file and download the restored file

You can also create keys and encrypt files on the web, then use the corresponding recovery file on the Flipper. Both applications use the same file format. The browser performs the encryption locally; files and passphrases are not sent to a server.

Unlike the Flipper, the web app leaves source files untouched and currently gives encrypted downloads random filenames. The original filename is still restored when you decrypt them.

You can change your passphrase in the web app without re encrypting your files. This protects the same private key with a new passphrase. Keep the new recovery file and remember that older copies still work with their original passphrases. The Flipper's stored recovery file is not updated automatically.

## How it works

Null uses public key encryption. A randomly generated public and private key form your identity:

- The public key encrypts files without needing a passphrase
- The private key decrypts files and is stored encrypted under your passphrase

Each encryption uses fresh temporary key material to derive a new encryption key. The original filename and contents are encrypted together, and an authentication tag allows Null to reject corrupted or modified ciphertext.

| Cryptography | Purpose |
| --- | --- |
| X25519 | Establish a shared secret |
| HKDF-SHA-256 | Derive a new file encryption key and nonce |
| AES-256-GCM | Encrypt and authenticate file contents and protect the private key |
| PBKDF2-HMAC-SHA-256 | Derive the key that protects your private key using 600,000 iterations and a random salt |

File encryption follows [HPKE (RFC 9180)](https://www.rfc-editor.org/rfc/rfc9180.html) base mode. The Flipper uses BearSSL and its native cryptographic APIs; the web app uses Web Crypto.

To avoid repeating the slow passphrase calculation, the Flipper temporarily keeps the unlocked private key in RAM. Null clears this cached key on exit or after five minutes of inactivity when no file operation is active.

## Security and limitations

Null is designed to protect selected files from someone browsing or copying the contents of your SD card. It uses established cryptographic algorithms, verifies files before replacing them and has been tested for interoperability between the Flipper and web app.

It does not encrypt the entire SD card, replace the Flipper PIN or provide a secure vault backed by hardware.

- **Deletion is not guaranteed secure erasure.** Previously deleted plaintext are potentially recoverable, including from SD card flash storage
- **Decrypted files are plaintext again.** Exiting Null clears the cached key, but does not automatically re encrypt restored files
- External filenames, approximate file sizes and recipient fingerprints remain visible
- A stolen recovery file can be attacked offline. Use a strong, unique passphrase
- Anyone with the public key can create an encrypted file for that identity. Null does not authenticate the sender
- A compromised device, browser or private key can expose your data
- Power loss or storage failure may leave incomplete or duplicate files. Keep independent backups
