# bsparkle

A lightweight, pure-Blood macOS self-updater library and release signing CLI—a Sparkle 2 replacement built on Blood's `pkg/http` + `pkg/http.tls`, `std.crypto.ed25519`, `std.crypto.Sha256`, and minimal Apple `Security.framework` / `Foundation` FFI.

## Features

- **Zero embedded frameworks or XPC helpers:** No `Sparkle.framework`, no `Installer.xpc` / `Downloader.xpc` / `Updater.app` inside-out codesigning.
- **Pure-Blood HTTPS + TLS:** Uses Blood's `http.Client.Live` + `http.Client.Redirects` (HTTPS-only by default, refuses HTTPS→HTTP downgrades, streams downloads directly to disk while hashing).
- **Three-layer verification:**
  1. Ed25519 signature over the entire `update.json` payload (`std.crypto.ed25519_verify_bytes`).
  2. Streaming SHA-256 + exact byte-length check on the downloaded `.zip`.
  3. `SecStaticCodeCheckValidityWithErrors` checking both `CFBundleIdentifier` and matching Developer ID Team ID (`subject.OU`) plus `CFBundleShortVersionString` parity before swapping.
- **Atomic swap + day-one admin elevation:**
  - Single-binary `--bsparkle-apply` helper (no extra executables to sign).
  - Direct detached swap via `NSFileManager replaceItemAtURL:` when writable.
  - Native Touch ID / password elevation via `AuthorizationExecuteWithPrivileges` + independent root-side `SecStaticCode` re-verification + `/bin/launchctl asuser <uid> /usr/bin/open` relaunch when `/Applications` isn't writable.
  - Detects Gatekeeper App Translocation (`SecTranslocateIsTranslocatedURL`) up front.
- **Zero-polling UI integration:** `bsparkle.with_client(cfg) { client => ... }` exposes a non-blocking `client.wake_fd()` self-pipe compatible with `ui.Window.watch_fd(...)`.

## CLI Usage

`bsparkle.cli.run_cli(args)` is exported directly by the library so any host project can wire a 5-line release-signing entrypoint:

```blood
namespace myapp.sign_update

pub fn main() -> u8 {
    provide { std.sys.Host } {
        let args = std.os.args()
        bsparkle.cli.run_cli(args.view_of())
    }
}
```

Then run:

```sh
# Generate an Ed25519 keypair
blood run myapp.sign_update.main -- keygen

# Sign a release archive and generate update.json
blood run myapp.sign_update.main -- sign \
  --version 0.2.0 \
  --min-macos 15.0 \
  --file dist/MyApp-0.2.0-arm64.zip \
  --url https://github.com/owner/repo/releases/download/v0.2.0/MyApp-0.2.0-arm64.zip \
  --key-env BSPARKLE_PRIVATE_KEY \
  --out dist/update.json

# Verify a signed update.json
blood run myapp.sign_update.main -- verify \
  --manifest dist/update.json \
  --pubkey "<base64-ed25519-public-key>"
```

## Development

```sh
blood check
blood test
blood lint
```
