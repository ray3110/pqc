use anyhow::{Context, Result, bail};
use pqc::{decrypt_path, encrypt_path};
#[cfg(windows)]
use std::process::Command as ProcessCommand;
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const HELP: &str = "\
pqc - post-quantum file encryption

Usage:
  pqc                         Show this help
  pqc --gui                    Open the Windows drag-and-drop interface
  pqc encrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
  pqc decrypt <INPUT> <OUTPUT> [--passphrase-file <FILE>]
  pqc help

Arguments:
  INPUT   File or directory to encrypt, or .pqc file to decrypt.
  OUTPUT  New output path. Encryption adds .pqc if OUTPUT has no extension.
          The parent directory must exist.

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
    Gui,
    Help,
    Action(Action),
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();

    match parse_args(args) {
        Ok(Parsed::Gui) => {
            #[cfg(windows)]
            {
                return match launch_gui() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        write_cli_output(&format!("error: {error:#}\n"), true);
                        ExitCode::from(1)
                    }
                };
            }

            #[cfg(not(windows))]
            {
                write_cli_output("error: GUI mode is only available on Windows\n", true);
                ExitCode::from(2)
            }
        }
        Ok(parsed) => match parsed {
            Parsed::Help => {
                write_cli_output(HELP, false);
                ExitCode::SUCCESS
            }
            Parsed::Action(action) => match execute(action) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    write_cli_output(&format!("error: {error:#}\n"), true);
                    ExitCode::from(1)
                }
            },
            Parsed::Gui => unreachable!("GUI mode is handled above"),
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
fn launch_gui() -> Result<()> {
    let executable = env::current_exe().context("cannot locate pqc.exe")?;
    let gui_executable = executable.with_file_name("pqc-gui.exe");
    ProcessCommand::new(&gui_executable)
        .spawn()
        .with_context(|| format!("cannot launch GUI '{}'", gui_executable.display()))?;
    Ok(())
}

fn execute(action: Action) -> Result<()> {
    let passphrase = read_passphrase(
        action.passphrase_file.as_deref(),
        matches!(action.command, Command::Encrypt),
    )?;

    match action.command {
        Command::Encrypt => {
            let output = encrypted_output_path(&action.output);
            encrypt_path(&action.input, &output, &passphrase[..])
        }
        Command::Decrypt => decrypt_path(&action.input, &action.output, &passphrase[..]),
    }
}

fn encrypted_output_path(path: &Path) -> PathBuf {
    if path.extension().is_none() {
        path.with_extension("pqc")
    } else {
        path.to_path_buf()
    }
}

fn parse_args<I>(args: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Ok(Parsed::Help);
    };

    if command == "--gui" {
        if args.next().is_some() {
            return Err("--gui does not accept other arguments".to_string());
        }
        return Ok(Parsed::Gui);
    }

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
    fn adds_pqc_extension_only_when_output_has_none() {
        assert_eq!(
            encrypted_output_path(Path::new("archive")),
            PathBuf::from("archive.pqc")
        );
        assert_eq!(
            encrypted_output_path(Path::new("archive.pqc")),
            PathBuf::from("archive.pqc")
        );
        assert_eq!(
            encrypted_output_path(Path::new("archive.bin")),
            PathBuf::from("archive.bin")
        );
    }

    #[test]
    fn rejects_missing_arguments() {
        assert!(matches!(parse(&[]).unwrap(), Parsed::Help));
        assert!(parse(&["encrypt", "input"]).is_err());
        assert!(parse(&["encrypt", "input", "output", "extra"]).is_err());
        assert!(parse(&["--invalid"]).is_err());
    }

    #[test]
    fn help_is_recognized() {
        assert!(matches!(parse(&["help"]).unwrap(), Parsed::Help));
        assert!(matches!(
            parse(&["encrypt", "--help"]).unwrap(),
            Parsed::Help
        ));
    }

    #[test]
    fn gui_mode_requires_no_other_arguments() {
        assert!(matches!(parse(&["--gui"]).unwrap(), Parsed::Gui));
        assert!(parse(&["--gui", "encrypt"]).is_err());
    }
}
