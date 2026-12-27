# Building Null

This directory is a standalone Flipper application project. The necessary BearSSL 0.6 sources and headers are included under `lib/bearssl/`. No other Null project, custom firmware patch, application installer or separate crypto-library setup is required.

## Build using uFBT

Follow the [step-by-step installation instructions](../README.md#getting-started) in the main README.

The SDK must match the installed firmware version and fork. Download the appropriate SDK ZIP, rename it to `flipper-sdk.zip` and keep it unextracted. The [official 1.5.1 SDK](https://update.flipperzero.one/builds/firmware/1.5.1/flipper-z-f7-sdk-1.5.1.zip) is the version used for the official firmware test.

The SDK is installed locally from the downloaded ZIP, avoiding the automatic SDK download. uFBT may still need to download its compiler toolchain.

**Official 1.5.1 SDK SHA-256:** `dfde39df32ba8a9789b26afc1d702579ad8399a1c285770637cfe3287b2e2ffe`

For more information, see the [uFBT documentation](https://github.com/flipperdevices/flipperzero-ufbt).

## Build and test status

- Clean source build with official firmware SDK **1.5.1**, target f7, API **88.2**, using uFBT 0.2.6: passed
- Desktop regression tests with the bundled BearSSL implementation: passed
- Runtime on a real Flipper with official firmware 1.5.1: passed (device owner test)

The SDK build verifies compilation and imported symbols; it does not establish on-device performance or hardware correctness.

## Optional desktop tests

Requires a C compiler, pkg-config and OpenSSL development headers. On macOS with Homebrew:

```sh
brew install openssl@3 pkg-config
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
```

Run from this directory:

```sh
sh tests/run-adapter-test.sh
sh tests/run-host-test.sh
```

The adapter test uses the actual bundled X25519, hashing and optimized password derivation, substituting OpenSSL for the device-specific AES and random number APIs. The storage test exercises actual BearSSL streaming encryption against an independent OpenSSL backend and a mock filesystem. Tests use disposable, publicly known fixtures only.

## Testing on official firmware

1. Back up the Flipper, the SD card and your Null recovery files separately. Keep the previous firmware build if you plan to restore it
2. Use qFlipper's Advanced controls to select the Release channel and install official firmware
3. Confirm that the firmware version matches the SDK used to build Null
4. Install `dist/null.fap` and launch Null from Tools
5. With disposable data, test creating or importing a key, encrypting and decrypting a file, restoring its original name and extension, and removing the source only after verification
6. Export the recovery key, test decryption in the web app, then encrypt a file on the web and decrypt it on the Flipper
7. Exit the app, reopen it, and confirm the next decryption requires your passphrase again

Use a spare SD card for the clean-install test if possible. Do not remove your working keys or personal files merely to test onboarding.
