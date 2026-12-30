// main.rs -- entry point for the ROB RUN spoofer.
// Windows 10/11 x64, admin required. Release builds are GUI-subsystem (no console).
// CLI modes (debug builds / terminal): --scan, --spoof [--rename], --restore.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod core;

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: *mut c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> *mut c_void;
}

/// True when the process can write HKLM (admin token).
fn is_admin() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            winreg::enums::KEY_SET_VALUE,
        )
        .is_ok()
}

/// Relaunches this exe elevated through the UAC "runas" verb.
fn relaunch_elevated() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let op = to_wide(OsStr::new("runas"));
    let file = to_wide(exe.as_os_str());
    let rc = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            ptr::null(),
            ptr::null(),
            1,
        )
    };
    (rc as isize) > 32
}

fn run_cli(args: &[String]) {
    let log = |s: String| println!("{}", s);
    if args.iter().any(|a| a == "--scan") {
        let snap = core::scan(&log);
        match serde_json::to_string_pretty(&snap) {
            Ok(j) => println!("{}", j),
            Err(e) => eprintln!("serialize: {}", e),
        }
    } else if args.iter().any(|a| a == "--spoof") {
        let rename = args.iter().any(|a| a == "--rename");
        if let Err(e) = core::spoof(&log, rename) {
            eprintln!("ERROR: {}", e);
        }
    } else if args.iter().any(|a| a == "--restore") {
        if let Err(e) = core::restore(&log) {
            eprintln!("ERROR: {}", e);
        }
    }
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args
        .iter()
        .any(|a| a == "--scan" || a == "--spoof" || a == "--restore")
    {
        run_cli(&args);
        return Ok(());
    }

    if !is_admin() && relaunch_elevated() {
        return Ok(());
    }
    let admin = is_admin();

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([880.0, 680.0])
            .with_min_inner_size([760.0, 540.0]),
        ..Default::default()
    };

    eframe::run_native(
        "ROB RUN Spoofer",
        options,
        Box::new(move |cc| Ok(Box::new(app::SpooferApp::new(cc, admin)))),
    )
}
