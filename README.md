# pqc

Post-quantum file and folder encryption for Windows, using ML-KEM-768,
XChaCha20-Poly1305, and Argon2id.

## Windows app

Run `pqc.exe` without arguments to open the native Windows interface. Drag one
file or folder onto the window:

- Items whose names end in `.pqc` are decrypted; other files and folders are
  encrypted.
- Encryption creates a sibling file named `<original-name>.pqc`. Decryption
  removes the `.pqc` suffix for its output name.
- Enter a passphrase; encryption asks you to confirm it.
- Existing outputs are never overwritten.

Folders are encrypted recursively. Symbolic links are not supported, and
directory entry paths must be valid UTF-8.

## Command line

The executable also supports terminal usage:

```text
pqc encrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
pqc decrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
pqc help
```

Without `--passphrase-file`, pqc prompts for a passphrase without echoing it;
encryption prompts for confirmation as well. A passphrase file supplies its
first line as the passphrase. The output's parent directory must already
exist, and existing outputs are not overwritten.

## Build

With the Rust MSVC toolchain installed, build the standalone release
executable from the repository root:

```powershell
cargo build --release
```

The output is `target\release\pqc.exe`. The application uses Windows system
APIs and does not require a separate installer.
