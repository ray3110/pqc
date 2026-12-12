use anyhow::{Context, Result, bail};
use pqc::{decrypt_path, encrypt_path};
use std::{
    ffi::OsString,
    mem::zeroed,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    thread,
};
use windows_sys::Win32::{
    Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
    Graphics::Gdi::{COLOR_WINDOW, InvalidateRect, UpdateWindow},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::EM_SETPASSWORDCHAR,
        Input::KeyboardAndMouse::{EnableWindow, VK_SPACE},
        Shell::{
            DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, HDROP,
            RemoveWindowSubclass, SetWindowSubclass,
        },
        WindowsAndMessaging::{
            BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CREATESTRUCTW, CreateWindowExW, DefWindowProcW,
            DispatchMessageW, ES_AUTOHSCROLL, ES_PASSWORD, GWLP_USERDATA, GetMessageW,
            GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, IDC_ARROW, LoadCursorW, MSG,
            MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, SW_HIDE, SW_SHOW,
            SendMessageW, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage, WM_APP,
            WM_CANCELMODE, WM_CAPTURECHANGED, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY,
            WM_DROPFILES, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS, WM_LBUTTONDOWN, WM_LBUTTONUP,
            WM_NCCREATE, WM_NCDESTROY, WNDCLASSW, WS_CHILD, WS_EX_ACCEPTFILES, WS_EX_CLIENTEDGE,
            WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE,
        },
    },
};
use zeroize::{Zeroize, Zeroizing};

const WINDOW_CLASS: &str = "PqcNativeWindow";
const WINDOW_TITLE: &str = "PQC - Post-Quantum File Encryption";
const ACTION_ID: usize = 1;
const PATH_ID: usize = 2;
const PASSWORD_ID: usize = 3;
const CONFIRM_ID: usize = 4;
const STATUS_ID: usize = 5;
const CONFIRM_LABEL_ID: usize = 6;
const PREVIEW_ID: usize = 7;
const PREVIEW_SUBCLASS_ID: usize = 1;
const OPERATION_COMPLETE: u32 = WM_APP + 1;
const PASSWORD_PREVIEW: u32 = WM_APP + 2;

struct UiState {
    path: Option<PathBuf>,
    path_label: HWND,
    password: HWND,
    preview: HWND,
    password_visible: bool,
    confirm: HWND,
    confirm_label: HWND,
    status: HWND,
    action: HWND,
    busy: bool,
}

impl UiState {
    fn new() -> Self {
        Self {
            path: None,
            path_label: null_mut(),
            password: null_mut(),
            preview: null_mut(),
            password_visible: false,
            confirm: null_mut(),
            confirm_label: null_mut(),
            status: null_mut(),
            action: null_mut(),
            busy: false,
        }
    }
}

pub fn run() -> Result<()> {
    unsafe {
        let instance = GetModuleHandleW(null());
        if instance.is_null() {
            bail!("cannot get the application instance");
        }

        let class_name = wide(WINDOW_CLASS);
        let window_title = wide(WINDOW_TITLE);
        let window_class = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: null_mut(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_WINDOW + 1) as isize as _,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };
        if RegisterClassW(&window_class) == 0 {
            bail!("cannot register the application window");
        }

        let mut state = Box::new(UiState::new());
        let window = CreateWindowExW(
            WS_EX_ACCEPTFILES,
            class_name.as_ptr(),
            window_title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            100,
            100,
            600,
            370,
            null_mut(),
            null_mut(),
            instance,
            (&mut *state as *mut UiState).cast(),
        );
        if window.is_null() {
            bail!("cannot create the application window");
        }

        ShowWindow(window, windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOW);
        UpdateWindow(window);

        let mut message: MSG = zeroed();
        loop {
            let result = GetMessageW(&mut message, null_mut(), 0, 0);
            if result == -1 {
                bail!("failed while waiting for a window message");
            }
            if result == 0 {
                break;
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    Ok(())
}

pub fn show_error(message: &str) {
    unsafe {
        let title = wide(WINDOW_TITLE);
        let message = wide(message);
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR
                | windows_sys::Win32::UI::WindowsAndMessaging::MB_OK,
        );
    }
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    if message == WM_NCCREATE {
        let create = unsafe { &*(lparam as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
        }
    }
    let state_ptr = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) as *mut UiState };

    match message {
        WM_CREATE => {
            if unsafe { create_controls(window, state_ptr) } {
                0
            } else {
                -1
            }
        }
        WM_DROPFILES => {
            unsafe { handle_drop(window, state_ptr, wparam as HDROP) };
            0
        }
        WM_COMMAND if (wparam & 0xffff) == ACTION_ID => {
            unsafe { start_operation(window, state_ptr) };
            0
        }
        PASSWORD_PREVIEW if !state_ptr.is_null() => {
            unsafe { set_password_preview(&mut *state_ptr, wparam != 0) };
            0
        }
        OPERATION_COMPLETE => {
            unsafe {
                finish_operation(
                    window,
                    state_ptr,
                    lparam as *mut std::result::Result<String, String>,
                )
            };
            0
        }
        WM_CLOSE if !state_ptr.is_null() && unsafe { (*state_ptr).busy } => {
            show_message(window, "Please wait for the current operation to finish.");
            0
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

unsafe fn create_controls(window: HWND, state: *mut UiState) -> bool {
    let instance = unsafe { GetModuleHandleW(null()) };
    let state = unsafe { &mut *state };
    control(
        window,
        instance,
        "STATIC",
        "Drop one file or folder here",
        WS_CHILD | WS_VISIBLE,
        24,
        20,
        540,
        28,
        0,
    );
    state.path_label = control(
        window,
        instance,
        "STATIC",
        "No file or folder selected",
        WS_CHILD | WS_VISIBLE,
        24,
        55,
        540,
        46,
        PATH_ID,
    );
    control(
        window,
        instance,
        "STATIC",
        "Passphrase",
        WS_CHILD | WS_VISIBLE,
        24,
        117,
        150,
        22,
        0,
    );
    state.password = control(
        window,
        instance,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD as u32 | ES_AUTOHSCROLL as u32,
        24,
        140,
        430,
        26,
        PASSWORD_ID,
    );
    state.preview = control(
        window,
        instance,
        "BUTTON",
        "Hold to show",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        462,
        140,
        102,
        26,
        PREVIEW_ID,
    );
    if state.preview.is_null()
        || unsafe {
            SetWindowSubclass(
                state.preview,
                Some(preview_button_proc),
                PREVIEW_SUBCLASS_ID,
                window as usize,
            )
        } == 0
    {
        return false;
    }
    state.confirm_label = control(
        window,
        instance,
        "STATIC",
        "Confirm passphrase",
        WS_CHILD | WS_VISIBLE,
        24,
        181,
        180,
        22,
        CONFIRM_LABEL_ID,
    );
    state.confirm = control(
        window,
        instance,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD as u32 | ES_AUTOHSCROLL as u32,
        24,
        204,
        540,
        26,
        CONFIRM_ID,
    );
    state.action = control(
        window,
        instance,
        "BUTTON",
        "Encrypt / Decrypt",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        24,
        250,
        170,
        32,
        ACTION_ID,
    );
    state.status = control(
        window,
        instance,
        "STATIC",
        "Files ending in .pqc are decrypted; other files and folders are encrypted.",
        WS_CHILD | WS_VISIBLE,
        24,
        298,
        540,
        36,
        STATUS_ID,
    );
    unsafe { DragAcceptFiles(window, 1) };
    !state.path_label.is_null()
        && !state.password.is_null()
        && !state.preview.is_null()
        && !state.confirm_label.is_null()
        && !state.confirm.is_null()
        && !state.action.is_null()
        && !state.status.is_null()
}

unsafe extern "system" fn preview_button_proc(
    button: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    parent_data: usize,
) -> LRESULT {
    let show = message == WM_LBUTTONDOWN || (message == WM_KEYDOWN && wparam == VK_SPACE as usize);
    let hide = matches!(
        message,
        WM_LBUTTONUP | WM_CAPTURECHANGED | WM_CANCELMODE | WM_KILLFOCUS
    ) || (message == WM_KEYUP && wparam == VK_SPACE as usize);

    if show || hide {
        unsafe {
            SendMessageW(
                parent_data as HWND,
                PASSWORD_PREVIEW,
                if show { 1 } else { 0 },
                0,
            )
        };
    }

    let result = unsafe { DefSubclassProc(button, message, wparam, lparam) };
    if message == WM_NCDESTROY {
        unsafe { RemoveWindowSubclass(button, Some(preview_button_proc), subclass_id) };
    }
    result
}

unsafe fn set_password_preview(state: &mut UiState, visible: bool) {
    if state.password_visible == visible {
        return;
    }
    state.password_visible = visible;
    unsafe {
        SendMessageW(
            state.password,
            EM_SETPASSWORDCHAR,
            if visible { 0 } else { '*' as usize },
            0,
        );
        InvalidateRect(state.password, null(), 1);
    }
}

fn control(
    parent: HWND,
    instance: HINSTANCE,
    class: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    id: usize,
) -> HWND {
    let ex_style = if class == "EDIT" { WS_EX_CLIENTEDGE } else { 0 };
    let class = wide(class);
    let text = wide(text);
    unsafe {
        CreateWindowExW(
            ex_style,
            class.as_ptr(),
            text.as_ptr(),
            style,
            x,
            y,
            width,
            height,
            parent,
            id as *mut _,
            instance,
            null(),
        )
    }
}

unsafe fn handle_drop(window: HWND, state: *mut UiState, drop: HDROP) {
    let count = unsafe { DragQueryFileW(drop, u32::MAX, null_mut(), 0) };
    if count != 1 {
        show_message(window, "Drop exactly one file or folder at a time.");
        unsafe { DragFinish(drop) };
        return;
    }

    let length = unsafe { DragQueryFileW(drop, 0, null_mut(), 0) };
    let mut path = vec![0u16; length as usize + 1];
    let copied = unsafe { DragQueryFileW(drop, 0, path.as_mut_ptr(), path.len() as u32) };
    unsafe { DragFinish(drop) };
    if copied == 0 {
        show_message(window, "Could not read the dropped path.");
        return;
    }

    let path = PathBuf::from(OsString::from_wide(&path[..copied as usize]));
    let state = unsafe { &mut *state };
    state.path = Some(path.clone());
    clear_text(state.password);
    clear_text(state.confirm);
    let description = match operation_for(&path) {
        Operation::Encrypt => format!("Encrypt to {}", encrypted_output(&path).display()),
        Operation::Decrypt => format!("Decrypt to {}", decrypted_output(&path).display()),
    };
    set_text(
        state.path_label,
        &format!("{}\n{description}", path.display()),
    );
    match operation_for(&path) {
        Operation::Encrypt => {
            unsafe {
                ShowWindow(state.confirm_label, SW_SHOW);
                ShowWindow(state.confirm, SW_SHOW);
            }
            set_text(
                state.status,
                "Enter and confirm a passphrase, then choose Encrypt / Decrypt.",
            );
        }
        Operation::Decrypt => {
            unsafe {
                ShowWindow(state.confirm_label, SW_HIDE);
                ShowWindow(state.confirm, SW_HIDE);
            }
            set_text(
                state.status,
                "Enter the passphrase, then choose Encrypt / Decrypt.",
            );
        }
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

unsafe fn start_operation(window: HWND, state: *mut UiState) {
    let state = unsafe { &mut *state };
    if state.busy {
        return;
    }
    let Some(input) = state.path.clone() else {
        show_message(window, "Drop a file or folder onto the window first.");
        return;
    };

    let passphrase = match read_secret(state.password) {
        Ok(passphrase) if !passphrase.is_empty() => passphrase,
        Ok(_) => {
            set_text(state.status, "Passphrase must not be empty.");
            return;
        }
        Err(error) => {
            set_text(state.status, &format!("{error:#}"));
            return;
        }
    };
    let operation = operation_for(&input);
    if matches!(operation, Operation::Encrypt) {
        let confirmation = match read_secret(state.confirm) {
            Ok(confirmation) => confirmation,
            Err(error) => {
                set_text(state.status, &format!("{error:#}"));
                return;
            }
        };
        if passphrase.as_slice() != confirmation.as_slice() {
            set_text(state.status, "Passphrases do not match.");
            return;
        }
    }
    clear_text(state.password);
    clear_text(state.confirm);

    let output = match operation {
        Operation::Encrypt => encrypted_output(&input),
        Operation::Decrypt => decrypted_output(&input),
    };
    state.busy = true;
    unsafe {
        EnableWindow(state.action, 0);
        set_text(state.status, "Working... Please wait.");
        UpdateWindow(window);
    }

    let result_window = window as isize;
    let spawned = thread::Builder::new()
        .name("pqc-operation".to_string())
        .spawn(move || {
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
            let payload = Box::into_raw(Box::new(result));
            let posted = unsafe {
                PostMessageW(
                    result_window as HWND,
                    OPERATION_COMPLETE,
                    0,
                    payload as LPARAM,
                )
            };
            if posted == 0 {
                unsafe { drop(Box::from_raw(payload)) };
            }
        });

    if let Err(error) = spawned {
        state.busy = false;
        unsafe { EnableWindow(state.action, 1) };
        set_text(
            state.status,
            &format!("Could not start the operation: {error}"),
        );
    }
}

unsafe fn finish_operation(
    window: HWND,
    state: *mut UiState,
    payload: *mut std::result::Result<String, String>,
) {
    if payload.is_null() {
        return;
    }
    let result = unsafe { *Box::from_raw(payload) };
    let state = unsafe { &mut *state };
    state.busy = false;
    unsafe { EnableWindow(state.action, 1) };
    match result {
        Ok(message) => {
            set_text(state.status, &message);
            clear_text(state.password);
            clear_text(state.confirm);
        }
        Err(error) => {
            set_text(state.status, &error);
            clear_text(state.password);
            clear_text(state.confirm);
            show_message(window, &error);
        }
    }
}

fn read_secret(control: HWND) -> Result<Zeroizing<Vec<u8>>> {
    let length = unsafe { GetWindowTextLengthW(control) };
    let mut buffer = Zeroizing::new(vec![0u16; length as usize + 1]);
    let copied = unsafe { GetWindowTextW(control, buffer.as_mut_ptr(), buffer.len() as i32) };
    if copied < 0 {
        bail!("could not read passphrase");
    }
    let mut value = Zeroizing::new(String::from_utf16_lossy(&buffer[..copied as usize]));
    let bytes = Zeroizing::new(value.as_bytes().to_vec());
    value.zeroize();
    Ok(bytes)
}

fn clear_text(control: HWND) {
    unsafe { SetWindowTextW(control, wide("").as_ptr()) };
}

fn set_text(control: HWND, text: &str) {
    let text = wide(text);
    unsafe { SetWindowTextW(control, text.as_ptr()) };
}

fn show_message(parent: HWND, message: &str) {
    unsafe {
        let message = wide(message);
        let title = wide(WINDOW_TITLE);
        MessageBoxW(
            parent,
            message.as_ptr(),
            title.as_ptr(),
            windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONINFORMATION
                | windows_sys::Win32::UI::WindowsAndMessaging::MB_OK,
        );
    }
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
