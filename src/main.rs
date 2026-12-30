// main.rs -- entry point for EndDesk Spoofer 1.2.
// Windows 10/11 x64, admin required. Release builds are GUI-subsystem (no console)
// and arm the anti-analysis guard before anything else runs.
// CLI modes (debug builds / terminal): --scan, --spoof [--rename] [--no-edid]
// [--no-volume] [--no-regids] [--no-clean], --restore, --clean, --report.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod clean;
mod core;
mod guard;
mod report;

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use obfstr::obfstr;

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
            obfstr!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            winreg::enums::KEY_SET_VALUE,
        )
        .is_ok()
}

/// Relaunches this exe elevated through the UAC "runas" verb.
fn relaunch_elevated() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let op = to_wide(OsStr::new(obfstr!("runas")));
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

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a.as_str() == flag)
}

fn run_cli(args: &[String]) {
    let log = |s: String| println!("{}", s);
    if has_flag(args, obfstr!("--telegram")) {
        let ok = core::open_telegram();
        let state = if ok {
            obfstr::obfstring!("opened")
        } else {
            obfstr::obfstring!("failed")
        };
        println!(
            "{} {} ({})",
            obfstr!("telegram:"),
            core::telegram_handle(),
            state
        );
        return;
    }
    if has_flag(args, obfstr!("--scan")) {
        let snap = core::scan(&log);
        match core::snapshot_to_json(&snap) {
            Ok(j) => println!("{}", j),
            Err(e) => eprintln!("{}", e),
        }
    } else if has_flag(args, obfstr!("--spoof")) {
        let opts = core::Options {
            rename_pc: has_flag(args, obfstr!("--rename")),
            edid: !has_flag(args, obfstr!("--no-edid")),
            volume: !has_flag(args, obfstr!("--no-volume")),
            registry_ids: !has_flag(args, obfstr!("--no-regids")),
            clean: !has_flag(args, obfstr!("--no-clean")),
            open_tg: !has_flag(args, obfstr!("--no-telegram")),
        };
        if let Err(e) = core::spoof(&log, &opts) {
            eprintln!("ERROR: {}", e);
        }
    } else if has_flag(args, obfstr!("--restore")) {
        if let Err(e) = core::restore(&log) {
            eprintln!("ERROR: {}", e);
        }
    } else if has_flag(args, obfstr!("--clean")) {
        let n = clean::clean_traces(&log);
        println!("cleaned: {}", n);
    } else if has_flag(args, obfstr!("--report")) {
        match report::export_report(&log) {
            Ok(p) => println!("report: {}", p.display()),
            Err(e) => eprintln!("ERROR: {}", e),
        }
    }
}

fn main() -> eframe::Result {
    guard::arm();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_cli = args.iter().any(|a| {
        let s = a.as_str();
        s == obfstr!("--scan")
            || s == obfstr!("--spoof")
            || s == obfstr!("--restore")
            || s == obfstr!("--clean")
            || s == obfstr!("--report")
            || s == obfstr!("--telegram")
    });
    if is_cli {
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
        obfstr!("EndDesk Spoofer"),
        options,
        Box::new(move |cc| Ok(Box::new(app::SpooferApp::new(cc, admin)))),
    )
}
