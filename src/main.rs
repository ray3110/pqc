#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use anyhow::{Context, Result, bail};
use pqc::{decrypt_path, encrypt_path};
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

#[cfg(windows)]
mod windows_ui;

const HELP: &str = "\
pqc - post-quantum file encryption

Usage:
  pqc                         Open the Windows drag-and-drop interface
  pqc encrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
  pqc decrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
  pqc help

Arguments:
  INPUT   File or directory to encrypt, or .pqc file to decrypt.
  OUTPUT  New output path. The parent directory must exist.

Options:
  --passphrase-file <FILE>  Read the passphrase from the first line of FILE.
  -h, --help                Show this help.

If --passphrase-file is omitted, pqc prompts without echoing.
Encryption asks for confirmation. Existing outputs are never overwritten.
Directory contents are encrypted recursively. Symbolic links and non-UTF-8
paths are rejected.
Algorithm: ML-KEM-768 + XChaCha20-Poly1305; passphrase KDF: Argon2id.
";

const MAX_PASSPHRASE_FILE_LINE: usize = 1024 * 1024;

#[derive(Clone, Copy)]
enum Command {
    Encrypt,
    Decrypt,
}

struct Action {
    command: Command,
    input: PathBuf,
    output: PathBuf,
    passphrase_file: Option<PathBuf>,
}

enum Parsed {
    Help,
    Action(Action),
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();

    #[cfg(windows)]
    if args.is_empty() {
        return match windows_ui::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                windows_ui::show_error(&format!("{error:#}"));
                ExitCode::from(1)
            }
        };
    }

    #[cfg(windows)]
    attach_parent_console();

    match parse_args(args) {
        Ok(Parsed::Help) => {
            write_cli_output(HELP, false);
            ExitCode::SUCCESS
        }
        Ok(Parsed::Action(action)) => match execute(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                write_cli_output(&format!("error: {error:#}\n"), true);
                ExitCode::from(1)
            }
        },
        Err(message) => {
            write_cli_output(&format!("error: {message}\n\n{HELP}"), true);
            ExitCode::from(2)
        }
    }
}

fn write_cli_output(text: &str, error: bool) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType, WriteFile},
            System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, WriteConsoleW},
        };

        let handle = GetStdHandle(if error {
            STD_ERROR_HANDLE
        } else {
            STD_OUTPUT_HANDLE
        });
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return;
        }

        if GetFileType(handle) == FILE_TYPE_CHAR {
            let wide: Vec<u16> = text.encode_utf16().collect();
            let mut written = 0;
            if WriteConsoleW(
                handle,
                wide.as_ptr(),
                wide.len() as u32,
                &mut written,
                std::ptr::null(),
            ) != 0
            {
                return;
            }
        }

        let mut written = 0;
        WriteFile(
            handle,
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        );
    }

    #[cfg(not(windows))]
    if error {
        eprint!("{text}");
    } else {
        print!("{text}");
    }
}

#[cfg(windows)]
fn attach_parent_console() {
    use std::{ffi::c_void, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::Console::{
            ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
            STD_OUTPUT_HANDLE, SetStdHandle,
        },
    };

    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            AllocConsole();
        }

        for (stream, device, access) in [
            (STD_INPUT_HANDLE, "CONIN$", GENERIC_READ),
            (STD_OUTPUT_HANDLE, "CONOUT$", GENERIC_WRITE),
            (STD_ERROR_HANDLE, "CONOUT$", GENERIC_WRITE),
        ] {
            let current = windows_sys::Win32::System::Console::GetStdHandle(stream);
            if !current.is_null() && current != INVALID_HANDLE_VALUE {
                continue;
            }

            let device: Vec<u16> = device.encode_utf16().chain(Some(0)).collect();
            let handle = CreateFileW(
                device.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut::<c_void>().cast(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            if handle != INVALID_HANDLE_VALUE {
                SetStdHandle(stream, handle);
            }
        }
    }
}

fn execute(action: Action) -> Result<()> {
    let passphrase = read_passphrase(
        action.passphrase_file.as_deref(),
        matches!(action.command, Command::Encrypt),
    )?;

    match action.command {
        Command::Encrypt => encrypt_path(&action.input, &action.output, &passphrase[..]),
        Command::Decrypt => decrypt_path(&action.input, &action.output, &passphrase[..]),
    }
}

fn parse_args<I>(args: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let command = args.next().ok_or_else(|| "missing command".to_string())?;

    if command == "help" || command == "--help" || command == "-h" {
        return Ok(Parsed::Help);
    }

    let command = match command.to_str() {
        Some("encrypt") => Command::Encrypt,
        Some("decrypt") => Command::Decrypt,
        Some(other) => return Err(format!("unknown command '{other}'")),
        None => return Err("command is not valid UTF-8".to_string()),
    };

    let mut passphrase_file = None;
    let mut positionals = Vec::new();
    let mut options_done = false;

    while let Some(argument) = args.next() {
        if !options_done {
            if argument == "--" {
                options_done = true;
                continue;
            }

            if argument == "--help" || argument == "-h" {
                return Ok(Parsed::Help);
            }

            if argument == "--passphrase-file" {
                if passphrase_file.is_some() {
                    return Err("--passphrase-file may be specified only once".to_string());
                }
                let value = args
                    .next()
                    .ok_or_else(|| "missing value for --passphrase-file".to_string())?;
                passphrase_file = Some(PathBuf::from(value));
                continue;
            }

            let text = argument.to_string_lossy();
            if text.starts_with('-') {
                return Err(format!("unknown option '{text}'"));
            }
        }

        positionals.push(argument);
    }

    if positionals.len() < 2 {
        return Err("missing input or output path".to_string());
    }
    if positionals.len() > 2 {
        return Err(format!(
            "unexpected argument '{}'",
            positionals[2].to_string_lossy()
        ));
    }

    let output = PathBuf::from(positionals.pop().expect("checked output path"));
    let input = PathBuf::from(positionals.pop().expect("checked input path"));

    Ok(Parsed::Action(Action {
        command,
        input,
        output,
        passphrase_file,
    }))
}

fn read_passphrase(file: Option<&Path>, confirm: bool) -> Result<Zeroizing<Vec<u8>>> {
    let passphrase = match file {
        Some(path) => read_passphrase_file(path)?,
        None => {
            let passphrase = rpassword::prompt_password("Passphrase: ")
                .context("failed to read the passphrase")?;
            if confirm {
                let confirmation = rpassword::prompt_password("Confirm passphrase: ")
                    .context("failed to read the passphrase confirmation")?;
                if passphrase != confirmation {
                    bail!("passphrases do not match");
                }
            }
            passphrase
        }
    };

    if passphrase.is_empty() {
        bail!("passphrase must not be empty");
    }

    Ok(Zeroizing::new(passphrase.into_bytes()))
}

fn read_passphrase_file(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("cannot open passphrase file '{}'", path.display()))?;
    let mut reader = BufReader::new(file).take((MAX_PASSPHRASE_FILE_LINE + 1) as u64);
    let mut bytes = Vec::new();
    reader
        .read_until(b'\n', &mut bytes)
        .with_context(|| format!("cannot read passphrase file '{}'", path.display()))?;

    if bytes.len() > MAX_PASSPHRASE_FILE_LINE {
        bail!("first line of the passphrase file is too long");
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }

    let passphrase = String::from_utf8(bytes)
        .with_context(|| format!("passphrase file '{}' is not valid UTF-8", path.display()))?;
    if passphrase.is_empty() {
        bail!("passphrase from the file is empty");
    }
    Ok(passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Parsed, String> {
        parse_args(arguments.iter().map(OsString::from))
    }

    #[test]
    fn parses_encrypt_command() {
        let parsed = parse(&["encrypt", "input", "output"]).unwrap();
        let Parsed::Action(action) = parsed else {
            panic!("expected an action");
        };
        assert!(matches!(action.command, Command::Encrypt));
        assert_eq!(action.input, PathBuf::from("input"));
        assert_eq!(action.output, PathBuf::from("output"));
    }

    #[test]
    fn parses_passphrase_file_and_double_dash() {
        let parsed = parse(&[
            "decrypt",
            "--passphrase-file",
            "secret.txt",
            "--",
            "-input",
            "-output",
        ])
        .unwrap();
        let Parsed::Action(action) = parsed else {
            panic!("expected an action");
        };
        assert!(matches!(action.command, Command::Decrypt));
        assert_eq!(action.passphrase_file, Some(PathBuf::from("secret.txt")));
        assert_eq!(action.input, PathBuf::from("-input"));
        assert_eq!(action.output, PathBuf::from("-output"));
    }

    #[test]
    fn rejects_missing_arguments() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["encrypt", "input"]).is_err());
        assert!(parse(&["encrypt", "input", "output", "extra"]).is_err());
    }

    #[test]
    fn help_is_recognized() {
        assert!(matches!(parse(&["help"]).unwrap(), Parsed::Help));
        assert!(matches!(
            parse(&["encrypt", "--help"]).unwrap(),
            Parsed::Help
        ));
    }
}
