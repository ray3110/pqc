use anyhow::{Context, Result, bail};
use pqc::{decrypt_path, encrypt_path};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::{CloseRequestResponse, ComponentHandle, Timer, Weak};
use std::{
    cell::{Cell, RefCell},
    ffi::OsString,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    ptr::null_mut,
    rc::Rc,
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    UI::{
        Shell::{
            DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, HDROP,
            RemoveWindowSubclass, SetWindowSubclass,
        },
        WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, WM_DROPFILES, WM_NCDESTROY},
    },
};
use zeroize::Zeroizing;

slint::include_modules!();

const WINDOW_TITLE: &str = "PQC - Post-Quantum File Encryption";
const DROP_SUBCLASS_ID: usize = 1;

struct DropContext {
    app: Weak<MainWindow>,
    selected_path: Rc<RefCell<Option<PathBuf>>>,
}

pub fn run() -> Result<()> {
    let app = MainWindow::new().context("could not create the Slint window")?;
    let selected_path = Rc::new(RefCell::new(None));
    let weak = app.as_weak();

    app.on_process_requested({
        let selected_path = Rc::clone(&selected_path);
        let weak = weak.clone();
        move || start_operation(&weak, &selected_path)
    });

    app.window().on_close_requested({
        let weak = weak.clone();
        move || match weak.upgrade() {
            Some(app) if app.get_busy() => {
                app.set_status_text("Please wait for the current operation to finish.".into());
                CloseRequestResponse::KeepWindowShown
            }
            _ => CloseRequestResponse::HideWindow,
        }
    });

    app.show().context("could not show the Slint window")?;
    let drop_context = Box::new(DropContext {
        app: weak,
        selected_path,
    });
    let context_ptr = (&*drop_context as *const DropContext) as usize;
    let hwnd = Rc::new(Cell::new(null_mut()));
    // The winit HWND is available only after the event loop creates the native window.
    Timer::single_shot(Duration::from_millis(10), {
        let hwnd = Rc::clone(&hwnd);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let native_hwnd = match native_window_handle(&app) {
                Ok(hwnd) => hwnd,
                Err(error) => {
                    show_error(&format!("{error:#}"));
                    close_after_drop_setup_error(&app);
                    return;
                }
            };
            unsafe {
                if SetWindowSubclass(native_hwnd, Some(drop_proc), DROP_SUBCLASS_ID, context_ptr)
                    == 0
                {
                    show_error("Could not enable file and folder drop support.");
                    close_after_drop_setup_error(&app);
                    return;
                }
                DragAcceptFiles(native_hwnd, 1);
            }
            hwnd.set(native_hwnd);
        }
    });

    let result = app.run().context("Slint event loop failed");
    let hwnd = hwnd.get();
    if !hwnd.is_null() {
        unsafe {
            DragAcceptFiles(hwnd, 0);
            RemoveWindowSubclass(hwnd, Some(drop_proc), DROP_SUBCLASS_ID);
        }
    }
    result
}

fn close_after_drop_setup_error(app: &MainWindow) {
    if let Err(error) = app.window().hide() {
        show_error(&format!(
            "Could not close the window after file-drop setup failed: {error}"
        ));
    }
}

fn native_window_handle(app: &MainWindow) -> Result<HWND> {
    let window_handle = app.window().window_handle();
    let handle = window_handle
        .window_handle()
        .context("could not get the native window handle")?;
    match handle.as_raw() {
        RawWindowHandle::Win32(handle) => Ok(handle.hwnd.get() as HWND),
        _ => bail!("Slint did not create a Win32 window"),
    }
}

pub fn show_error(message: &str) {
    unsafe {
        let title = wide(WINDOW_TITLE);
        let message = wide(message);
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_ICONERROR | MB_OK,
        );
    }
}

unsafe extern "system" fn drop_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    context: usize,
) -> LRESULT {
    if message == WM_DROPFILES {
        unsafe {
            handle_drop(&*(context as *const DropContext), wparam as HDROP);
        }
        return 0;
    }

    let result = unsafe { DefSubclassProc(window, message, wparam, lparam) };
    if message == WM_NCDESTROY {
        unsafe { RemoveWindowSubclass(window, Some(drop_proc), subclass_id) };
    }
    result
}

unsafe fn handle_drop(context: &DropContext, drop: HDROP) {
    let count = unsafe { DragQueryFileW(drop, u32::MAX, null_mut(), 0) };
    if count != 1 {
        set_status(context, "Drop exactly one file or folder at a time.");
        unsafe { DragFinish(drop) };
        return;
    }

    let length = unsafe { DragQueryFileW(drop, 0, null_mut(), 0) };
    let mut path = vec![0u16; length as usize + 1];
    let copied = unsafe { DragQueryFileW(drop, 0, path.as_mut_ptr(), path.len() as u32) };
    unsafe { DragFinish(drop) };
    if copied == 0 {
        set_status(context, "Could not read the dropped path.");
        return;
    }

    let path = PathBuf::from(OsString::from_wide(&path[..copied as usize]));
    *context.selected_path.borrow_mut() = Some(path.clone());

    if let Some(app) = context.app.upgrade() {
        app.set_selected_path(path.display().to_string().into());
        app.set_is_encrypted(matches!(operation_for(&path), Operation::Decrypt));
        app.set_passphrase("".into());
        app.set_confirmation("".into());
        app.set_reveal_passphrase(false);
        app.set_status_text(
            match operation_for(&path) {
                Operation::Encrypt => "Enter and confirm a passphrase, then encrypt.".to_string(),
                Operation::Decrypt => "Enter the passphrase, then decrypt.".to_string(),
            }
            .into(),
        );
    }
}

fn set_status(context: &DropContext, status: &str) {
    if let Some(app) = context.app.upgrade() {
        app.set_status_text(status.into());
    }
}

fn start_operation(app: &Weak<MainWindow>, selected_path: &Rc<RefCell<Option<PathBuf>>>) {
    let Some(ui) = app.upgrade() else {
        return;
    };
    if ui.get_busy() {
        return;
    }
    let Some(input) = selected_path.borrow().clone() else {
        ui.set_status_text("Drop a file or folder onto the window first.".into());
        return;
    };

    let passphrase = Zeroizing::new(ui.get_passphrase().to_string());
    if passphrase.is_empty() {
        ui.set_status_text("Passphrase must not be empty.".into());
        return;
    }

    let operation = operation_for(&input);
    if matches!(operation, Operation::Encrypt) {
        let confirmation = Zeroizing::new(ui.get_confirmation().to_string());
        if passphrase.as_bytes() != confirmation.as_bytes() {
            ui.set_status_text("Passphrases do not match.".into());
            return;
        }
    }

    ui.set_passphrase("".into());
    ui.set_confirmation("".into());
    ui.set_reveal_passphrase(false);
    ui.set_busy(true);
    ui.set_status_text(
        match operation {
            Operation::Encrypt => "Encrypting... Please wait.",
            Operation::Decrypt => "Decrypting... Please wait.",
        }
        .into(),
    );

    let output = match operation {
        Operation::Encrypt => encrypted_output(&input),
        Operation::Decrypt => decrypted_output(&input),
    };
    let weak = app.clone();
    let spawned = thread::Builder::new()
        .name("pqc-operation".to_string())
        .spawn(move || {
            let passphrase = Zeroizing::new(passphrase.as_bytes().to_vec());
            let result = match operation {
                Operation::Encrypt => {
                    encrypt_path(&input, &output, &passphrase).context("encryption failed")
                }
                Operation::Decrypt => {
                    decrypt_path(&input, &output, &passphrase).context("decryption failed")
                }
            }
            .map(|()| format!("Done. Output saved to {}", output.display()))
            .map_err(|error| format!("{error:#}"));

            if let Err(error) = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_busy(false);
                    match result {
                        Ok(message) => ui.set_status_text(message.into()),
                        Err(error) => {
                            ui.set_status_text(error.clone().into());
                            show_error(&error);
                        }
                    }
                }
            }) {
                eprintln!("Could not update the UI after the operation: {error}");
            }
        });

    if let Err(error) = spawned {
        ui.set_busy(false);
        ui.set_status_text(format!("Could not start the operation: {error}").into());
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Encrypt,
    Decrypt,
}

fn operation_for(path: &Path) -> Operation {
    let is_encrypted = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("pqc"));
    if is_encrypted {
        Operation::Decrypt
    } else {
        Operation::Encrypt
    }
}

fn encrypted_output(path: &Path) -> PathBuf {
    let mut output = path.as_os_str().to_os_string();
    output.push(".pqc");
    PathBuf::from(output)
}

fn decrypted_output(path: &Path) -> PathBuf {
    let mut output = path.to_path_buf();
    output.set_extension("");
    output
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_operation_from_pqc_extension_case_insensitively() {
        assert!(matches!(
            operation_for(Path::new("document.PQC")),
            Operation::Decrypt
        ));
        assert!(matches!(
            operation_for(Path::new("folder")),
            Operation::Encrypt
        ));
    }

    #[test]
    fn derives_sibling_outputs_without_overwriting_input_path() {
        assert_eq!(
            encrypted_output(Path::new("notes.txt")),
            PathBuf::from("notes.txt.pqc")
        );
        assert_eq!(
            decrypted_output(Path::new("notes.txt.pqc")),
            PathBuf::from("notes.txt")
        );
    }
}
