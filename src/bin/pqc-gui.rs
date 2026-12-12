#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "../windows_ui.rs"]
mod windows_ui;

fn main() {
    #[cfg(windows)]
    if let Err(error) = windows_ui::run() {
        windows_ui::show_error(&format!("{error:#}"));
        std::process::exit(1);
    }

    #[cfg(not(windows))]
    {
        eprintln!("pqc-gui is only available on Windows");
        std::process::exit(1);
    }
}
