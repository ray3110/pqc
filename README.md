# pqc

Post-quantum file and folder encryption for Windows, using ML-KEM-768,
XChaCha20-Poly1305, and Argon2id.

## Windows GUI

Run `pqc.exe --gui` to open the native Windows interface. Keep `pqc-gui.exe`
in the same directory as `pqc.exe`; the CLI launches it for GUI mode. Drag one
file or folder onto the window:

- Items whose names end in `.pqc` are decrypted; other files and folders are
  encrypted.
- Encryption creates a sibling file named `<original-name>.pqc`. Decryption
  removes the `.pqc` suffix for its output name.
- Enter a passphrase; encryption asks you to confirm it.
- Use the Show button to reveal the passphrase; select Hide to mask it again.
- Existing outputs are never overwritten.

Folders are encrypted recursively. Symbolic links are not supported, and
directory entry paths must be valid UTF-8.

## Command line

The executable uses command-line mode by default. Encrypt or decrypt a file or
folder from a terminal. Running `pqc` without arguments displays help; invalid
arguments show an error followed by the help text:

```text
pqc encrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
pqc decrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
pqc help
```

On Windows, pass `--gui` to open the graphical interface instead:

```text
pqc --gui
```

Without `--passphrase-file`, pqc prompts for a passphrase without echoing it;
encryption prompts for confirmation as well. A passphrase file supplies its
first line as the passphrase. The output's parent directory must already
exist, and existing outputs are not overwritten. For encryption, `.pqc` is
appended to the output path only when it has no extension; existing extensions
are preserved.

## Build

With the Rust MSVC toolchain installed, build the release executables from the
repository root:

```powershell
cargo build --release
```

The outputs are `target\release\pqc.exe` and `target\release\pqc-gui.exe`. Keep
both executables together; `pqc.exe --gui` starts the GUI companion. The
application uses Windows system APIs and does not require a separate installer.
