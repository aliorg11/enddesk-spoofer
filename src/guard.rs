// guard.rs -- runtime anti-analysis layer for EndDesk Spoofer (release builds only).
// Probes: kernel32 debugger APIs, PEB flags, ntdll debug info classes, process
// list against hashed reversing-tool names, and a timing probe. Any hit exits
// silently before any spoof work runs. Debug builds are unaffected so `cargo run`
// stays testable.

#![allow(dead_code)]

use std::ffi::c_void;
use std::ptr;

use obfstr::obfcstr;

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn IsDebuggerPresent() -> i32;
    fn CheckRemoteDebuggerPresent(h_process: *mut c_void, pb_debugger_present: *mut i32) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
    fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetTickCount64() -> u64;
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: *mut c_void,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

// ------------------------------- basic probes -------------------------------

#[cfg(target_arch = "x86_64")]
fn peb_flags() -> (u8, u32) {
    let peb_addr: u64;
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb_addr, options(nostack));
        let peb = peb_addr as *const u8;
        let being_debugged = *peb.add(2);
        let global_flag = *(peb.add(0xBC) as *const u32);
        (being_debugged, global_flag)
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn peb_flags() -> (u8, u32) {
    (0, 0)
}

fn nt_debug_probes() -> bool {
    unsafe {
        let ntdll = GetModuleHandleA(obfcstr!(c"ntdll.dll").as_ptr() as *const u8);
        if ntdll.is_null() {
            return false;
        }
        let proc = GetProcAddress(
            ntdll,
            obfcstr!(c"NtQueryInformationProcess").as_ptr() as *const u8,
        );
        if proc.is_null() {
            return false;
        }
        let ntqip: NtQueryInformationProcessFn = std::mem::transmute(proc);
        let cur = GetCurrentProcess();

        // ProcessDebugPort (7): non-zero port means a debugger is attached.
        let mut port: usize = 0;
        let st = ntqip(
            cur,
            7,
            &mut port as *mut usize as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            ptr::null_mut(),
        );
        if st >= 0 && port != 0 {
            return true;
        }

        // ProcessDebugObjectHandle (0x1E): success + non-null handle means debugged.
        let mut handle: usize = 0;
        let st = ntqip(
            cur,
            0x1E,
            &mut handle as *mut usize as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            ptr::null_mut(),
        );
        if st >= 0 && handle != 0 {
            return true;
        }

        // ProcessDebugFlags (0x1F): 0 means "no debug inherit" -> debugged.
        let mut flags: u32 = 1;
        let st = ntqip(
            cur,
            0x1F,
            &mut flags as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            ptr::null_mut(),
        );
        if st >= 0 && flags == 0 {
            return true;
        }

        false
    }
}

fn api_probe() -> bool {
    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote = 0i32;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
            return true;
        }
    }
    let (being_debugged, global_flag) = peb_flags();
    if being_debugged != 0 || (global_flag & 0x70) != 0 {
        return true;
    }
    if nt_debug_probes() {
        return true;
    }
    false
}

fn timing_probe() -> bool {
    let start = unsafe { GetTickCount64() };
    let mut acc: u64 = 0x1234_5678;
    let mut i: u64 = 0;
    while i < 4_000_000 {
        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i);
        i += 1;
    }
    std::hint::black_box(acc);
    let end = unsafe { GetTickCount64() };
    end.saturating_sub(start) > 1200
}

// ------------------------------ process screen ------------------------------
// Reversing/debugging tool names are hashed at compile time (djb2 in obfstr);
// the binary carries only the 32-bit hashes, never the names.

const TOOL_HASHES: &[u32] = &[
    obfstr::hash("x64dbg.exe"),
    obfstr::hash("x32dbg.exe"),
    obfstr::hash("x64dbg.dll"),
    obfstr::hash("ida.exe"),
    obfstr::hash("ida64.exe"),
    obfstr::hash("idaw.exe"),
    obfstr::hash("idaw64.exe"),
    obfstr::hash("idat.exe"),
    obfstr::hash("idat64.exe"),
    obfstr::hash("windbg.exe"),
    obfstr::hash("windbgx.exe"),
    obfstr::hash("cdb.exe"),
    obfstr::hash("ntsd.exe"),
    obfstr::hash("kd.exe"),
    obfstr::hash("ollydbg.exe"),
    obfstr::hash("dnspy.exe"),
    obfstr::hash("dnspy-x86.exe"),
    obfstr::hash("ilspy.exe"),
    obfstr::hash("dotpeek.exe"),
    obfstr::hash("ghidra.exe"),
    obfstr::hash("binaryninja.exe"),
    obfstr::hash("radare2.exe"),
    obfstr::hash("processhacker.exe"),
    obfstr::hash("systeminformer.exe"),
    obfstr::hash("cheatengine-x86_64.exe"),
    obfstr::hash("cheatengine-x86_64-sse4-avx2.exe"),
    obfstr::hash("cheatengine-i386.exe"),
    obfstr::hash("pestudio.exe"),
    obfstr::hash("die.exe"),
    obfstr::hash("hxd.exe"),
];

fn scan_processes() -> bool {
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == (-1isize as *mut c_void) {
            return false;
        }
        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut found = false;
        let mut ok = Process32FirstW(snap, &mut entry) != 0;
        while ok {
            let len = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            if len > 0 {
                let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]).to_lowercase();
                let h = obfstr::hash(&name);
                if TOOL_HASHES.contains(&h) {
                    found = true;
                    break;
                }
            }
            ok = Process32NextW(snap, &mut entry) != 0;
        }
        CloseHandle(snap);
        found
    }
}

// ---------------------------------- public ----------------------------------

fn check_now() -> bool {
    api_probe() || timing_probe() || scan_processes()
}

/// Arms the guard. Release builds exit silently if anything probes back;
/// debug builds compile this to a no-op.
pub fn arm() {
    #[cfg(not(debug_assertions))]
    {
        if check_now() {
            std::process::exit(0);
        }
        std::thread::spawn(|| loop {
            std::thread::sleep(std::time::Duration::from_millis(1800));
            if api_probe() || scan_processes() {
                std::process::exit(0);
            }
        });
    }
}
