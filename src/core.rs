// core.rs -- registry + adapter + backup/spoof/restore logic for the ROB RUN spoofer.
// Target: Windows 10/11 x64. Write operations require an elevated process.
// Pure user-mode surface: MAC addresses (NetworkAddress override per adapter) and
// the registry identifiers Windows exposes (MachineGuid, ProductId, InstallDate,
// RegisteredOwner/Organization, optional ComputerName).
// Firmware-burned IDs (SMBIOS UUID/serials, disk serial, CPUID, GPU) are NOT reachable
// from user mode -- that needs a kernel driver.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use winreg::enums::*;
use winreg::RegKey;
use wmi::WMIConnection;

const CV_PATH: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CRYPT_PATH: &str = r"SOFTWARE\Microsoft\Cryptography";
const NET_CLASS_PATH: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
const NET_CONN_PATH: &str =
    r"SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}";
const BACKUP_NAME: &str = "hwid_backup.json";

#[repr(C)]
struct Systemtime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLocalTime(lp_system_time: *mut Systemtime);
    fn SetComputerNameExW(name_type: i32, lp_buffer: *const u16) -> i32;
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AdapterInfo {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Id")]
    pub id: Option<String>,
    #[serde(rename = "InterfaceDescription")]
    pub interface_description: String,
    #[serde(rename = "MacAddress")]
    pub mac_address: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    #[serde(rename = "Timestamp")]
    pub timestamp: String,
    #[serde(rename = "ComputerName")]
    pub computer_name: String,
    #[serde(rename = "MachineGuid")]
    pub machine_guid: String,
    #[serde(rename = "ProductId")]
    pub product_id: String,
    #[serde(rename = "Adapters")]
    pub adapters: Vec<AdapterInfo>,
    #[serde(rename = "InstallDate")]
    pub install_date: u32,
    #[serde(rename = "RegisteredOwner")]
    pub registered_owner: String,
    #[serde(rename = "RegisteredOrganization")]
    pub registered_organization: String,
}

#[derive(Deserialize, Debug)]
struct WmiNetAdapter {
    #[serde(rename = "GUID")]
    guid: Option<String>,
    #[serde(rename = "MACAddress")]
    mac_address: Option<String>,
    #[serde(rename = "NetConnectionID")]
    net_connection_id: Option<String>,
}

// ------------------------------ small helpers -------------------------------

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

fn pad2(v: u8) -> String {
    format!("{:02X}", v)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    for x in b.iter_mut() {
        *x = rand::random();
    }
    b
}

fn random_mac() -> String {
    // Locally administered unicast: bit0=0 (unicast), bit1=1 (local).
    let mut b = random_bytes::<6>();
    b[0] = (b[0] & 0xFE) | 0x02;
    format!(
        "{}-{}-{}-{}-{}-{}",
        pad2(b[0]),
        pad2(b[1]),
        pad2(b[2]),
        pad2(b[3]),
        pad2(b[4]),
        pad2(b[5])
    )
}

fn random_guid() -> String {
    // RFC 4122 version 4 UUID, uppercase to match Windows' MachineGuid style.
    let mut b = random_bytes::<16>();
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let hex = |r: &[u8]| r.iter().map(|x| pad2(*x)).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16])
    )
}

fn random_product_id() -> String {
    format!(
        "{:05}-{:05}-{:05}",
        rand::random_range(0..100_000u32),
        rand::random_range(0..100_000u32),
        rand::random_range(0..100_000u32)
    )
}

fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn now_string() -> String {
    let mut st = Systemtime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.year, st.month, st.day, st.hour, st.minute, st.second
    )
}

fn dash_or_na(s: &str) -> &str {
    if s.trim().is_empty() {
        "n/a"
    } else {
        s
    }
}

// ------------------------------- backup paths -------------------------------

pub fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn app_backup_path() -> PathBuf {
    app_dir().join(BACKUP_NAME)
}

/// Finds an existing backup: app dir first, then legacy `robrun-unban` folders
/// next to the exe, then the current working directory (and its robrun-unban).
pub fn find_existing_backup() -> Option<PathBuf> {
    let dir = app_dir();
    let mut candidates = vec![dir.join(BACKUP_NAME)];
    if let Some(p1) = dir.parent() {
        candidates.push(p1.join("robrun-unban").join(BACKUP_NAME));
        if let Some(p2) = p1.parent() {
            candidates.push(p2.join("robrun-unban").join(BACKUP_NAME));
        }
        candidates.push(p1.join(BACKUP_NAME));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(BACKUP_NAME));
        candidates.push(cwd.join("robrun-unban").join(BACKUP_NAME));
    }
    candidates.into_iter().find(|p| p.is_file())
}

// ----------------------------- registry writers -----------------------------

fn reg_write_string(path: &str, name: &str, value: &str) -> Result<(), String> {
    let key = hklm()
        .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE)
        .map_err(|e| format!("open HKLM\\{}: {}", path, e))?;
    key.set_value(name, &value.to_string())
        .map_err(|e| format!("set {}\\{}: {}", path, name, e))
}

fn reg_write_u32(path: &str, name: &str, value: u32) -> Result<(), String> {
    let key = hklm()
        .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE)
        .map_err(|e| format!("open HKLM\\{}: {}", path, e))?;
    key.set_value(name, &value)
        .map_err(|e| format!("set {}\\{}: {}", path, name, e))
}

// ------------------------------ adapter layer -------------------------------

fn is_virtual_desc(desc: &str) -> bool {
    let d = desc.to_lowercase();
    [
        "virtual",
        "loopback",
        "kernel debug",
        "wan miniport",
        "wintun",
        "openvpn data channel",
    ]
    .iter()
    .any(|p| d.contains(p))
}

fn normalize_guid(s: &str) -> String {
    let t = s
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_uppercase();
    format!("{{{}}}", t)
}

fn connection_name(guid: &str) -> Option<String> {
    let path = format!(r"{}\{}\Connection", NET_CONN_PATH, guid);
    hklm()
        .open_subkey(path)
        .ok()
        .and_then(|k| k.get_value::<String, _>("").ok())
        .filter(|s| !s.is_empty())
}

/// Enumerates spoofable adapters from the network class registry key (authoritative
/// for the NetworkAddress override), enriched with live MAC + friendly name from
/// WMI when available.
fn enumerate_adapters(wmi: Option<&WMIConnection>) -> Vec<AdapterInfo> {
    let mut wmi_map: HashMap<String, WmiNetAdapter> = HashMap::new();
    if let Some(conn) = wmi {
        if let Ok(rows) = conn.raw_query::<WmiNetAdapter>(
            "SELECT Name, NetConnectionID, GUID, MACAddress FROM Win32_NetworkAdapter WHERE GUID IS NOT NULL",
        ) {
            for r in rows {
                if let Some(g) = &r.guid {
                    wmi_map.insert(normalize_guid(g), r);
                }
            }
        }
    }

    let mut out = Vec::new();
    let Ok(class) = hklm().open_subkey(NET_CLASS_PATH) else {
        return out;
    };
    let mut keys: Vec<String> = class.enum_keys().filter_map(|k| k.ok()).collect();
    keys.sort();
    for key_name in keys {
        if !key_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(sub) = class.open_subkey(&key_name) else {
            continue;
        };
        let Ok(guid_val) = sub.get_value::<String, _>("NetCfgInstanceId") else {
            continue;
        };
        if guid_val.trim().is_empty() {
            continue;
        }
        let desc: String = sub.get_value("DriverDesc").unwrap_or_default();
        if is_virtual_desc(&desc) {
            continue;
        }
        let g = normalize_guid(&guid_val);
        let w = wmi_map.get(&g);
        let mac = w
            .and_then(|x| x.mac_address.clone())
            .map(|m| m.replace(':', "-").to_uppercase())
            .unwrap_or_default();
        let name = w
            .and_then(|x| x.net_connection_id.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| connection_name(&g))
            .unwrap_or_else(|| desc.clone());
        out.push(AdapterInfo {
            name,
            id: Some(guid_val),
            interface_description: desc,
            mac_address: mac,
        });
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// Writes NetworkAddress (hex, no dashes) under the class subkey whose
/// NetCfgInstanceId equals the adapter GUID.
fn set_network_address(adapter_guid: &str, hex_mac: &str) -> Result<(), String> {
    let class = hklm()
        .open_subkey(NET_CLASS_PATH)
        .map_err(|e| format!("open network class: {}", e))?;
    for name in class.enum_keys().filter_map(|k| k.ok()) {
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(sub) = class.open_subkey(&name) else {
            continue;
        };
        let id: String = sub.get_value("NetCfgInstanceId").unwrap_or_default();
        if id.eq_ignore_ascii_case(adapter_guid) {
            let sub = class
                .open_subkey_with_flags(&name, KEY_SET_VALUE | KEY_QUERY_VALUE)
                .map_err(|e| format!("open class subkey {}: {}", name, e))?;
            sub.set_value("NetworkAddress", &hex_mac.to_string())
                .map_err(|e| format!("set NetworkAddress: {}", e))?;
            return Ok(());
        }
    }
    Err(format!("adapter {} not found in class registry", adapter_guid))
}

fn netsh_iface(name: &str, state: &str) -> Result<(), String> {
    let arg = format!("name={}", name);
    let out = std::process::Command::new("netsh")
        .args(["interface", "set", "interface", &arg, &format!("admin={}", state)])
        .output()
        .map_err(|e| format!("spawn netsh: {}", e))?;
    if out.status.success() {
        return Ok(());
    }
    let mut msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if msg.is_empty() {
        msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    }
    Err(msg)
}

/// Restarts the adapter so the NetworkAddress override takes effect.
/// Returns a short status tag for the log line.
fn restart_adapter(name: &str) -> String {
    let _ = netsh_iface(name, "disabled");
    std::thread::sleep(std::time::Duration::from_millis(800));
    let mut last_err = String::new();
    for _ in 0..3 {
        match netsh_iface(name, "enabled") {
            Ok(()) => {
                std::thread::sleep(std::time::Duration::from_millis(600));
                return "applied".to_string();
            }
            Err(e) => {
                last_err = e;
                std::thread::sleep(std::time::Duration::from_millis(700));
            }
        }
    }
    format!("enable failed: {}", last_err)
}

// --------------------------------- scanning ---------------------------------

fn read_registry() -> Snapshot {
    let mut s = Snapshot::default();
    if let Ok(cv) = hklm().open_subkey(CV_PATH) {
        s.product_id = cv.get_value("ProductId").unwrap_or_default();
        s.install_date = cv.get_value("InstallDate").unwrap_or(0);
        s.registered_owner = cv.get_value("RegisteredOwner").unwrap_or_default();
        s.registered_organization = cv.get_value("RegisteredOrganization").unwrap_or_default();
    }
    if let Ok(ck) = hklm().open_subkey(CRYPT_PATH) {
        s.machine_guid = ck.get_value("MachineGuid").unwrap_or_default();
    }
    s.computer_name = std::env::var("COMPUTERNAME").unwrap_or_default();
    s.timestamp = now_string();
    s
}

/// Full fingerprint snapshot: registry identifiers + spoofable adapters.
pub fn scan(log: &dyn Fn(String)) -> Snapshot {
    let mut snap = read_registry();
    let wmi = match WMIConnection::new() {
        Ok(w) => Some(w),
        Err(e) => {
            log(format!("WMI init failed: {}", e));
            None
        }
    };
    snap.adapters = enumerate_adapters(wmi.as_ref());
    snap
}

// ---------------------------------- spoof -----------------------------------

pub fn spoof(log: &dyn Fn(String), rename_pc: bool) -> Result<(), String> {
    let bp = app_backup_path();
    let mut pre_scanned: Option<Snapshot> = None;

    if !bp.exists() {
        if let Some(found) = find_existing_backup() {
            if found != bp {
                if let Some(parent) = bp.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                match fs::copy(&found, &bp) {
                    Ok(_) => log(format!("Imported existing backup: {}", found.display())),
                    Err(e) => log(format!("Could not copy backup {}: {}", found.display(), e)),
                }
            }
        } else {
            log("No backup found -- saving current identifiers...".to_string());
            let snap = scan(log);
            let json = serde_json::to_string_pretty(&snap)
                .map_err(|e| format!("serialize backup: {}", e))?;
            fs::write(&bp, json).map_err(|e| format!("write backup {}: {}", bp.display(), e))?;
            log(format!("Backup written: {}", bp.display()));
            pre_scanned = Some(snap);
        }
    } else {
        log(format!("Backup kept: {}", bp.display()));
    }

    let snap = pre_scanned.unwrap_or_else(|| scan(log));

    // 1. MAC addresses -- every spoofable adapter.
    if snap.adapters.is_empty() {
        log("No spoofable network adapters found -- skipping MAC layer.".to_string());
    }
    for a in &snap.adapters {
        let Some(guid) = a.id.as_deref().filter(|g| !g.is_empty()) else {
            continue;
        };
        let new_mac = random_mac();
        let hex = new_mac.replace('-', "");
        match set_network_address(guid, &hex) {
            Ok(()) => {
                let how = restart_adapter(&a.name);
                log(format!(
                    "MAC  {:<24} {} -> {}  [{}]",
                    a.name,
                    dash_or_na(&a.mac_address),
                    new_mac,
                    how
                ));
            }
            Err(e) => log(format!("MAC  {:<24} FAILED: {}", a.name, e)),
        }
    }

    // 2. MachineGuid -- fresh GUID.
    let new_guid = random_guid();
    reg_write_string(CRYPT_PATH, "MachineGuid", &new_guid)?;
    log(format!("MachineGuid -> {}", new_guid));

    // 3. ProductId -- fresh numeric id in valid format.
    let new_pid = random_product_id();
    reg_write_string(CV_PATH, "ProductId", &new_pid)?;
    log(format!("ProductId -> {}", new_pid));

    // 4. InstallDate -- fresh plausible past timestamp (Unix seconds, 1 day..~3 years ago).
    let back = rand::random_range(86_400u32..94_608_000u32);
    let new_install = unix_now().saturating_sub(back);
    reg_write_u32(CV_PATH, "InstallDate", new_install)?;
    log(format!("InstallDate -> {}", new_install));

    // 5. RegisteredOwner / Organization -- fresh cosmetic identity.
    let owner = format!("Player{}", rand::random_range(1000u32..100_000));
    reg_write_string(CV_PATH, "RegisteredOwner", &owner)?;
    reg_write_string(CV_PATH, "RegisteredOrganization", &owner)?;
    log(format!("RegisteredOwner/Org -> {}", owner));

    // 6. Optional: computer name (applies on reboot).
    if rename_pc {
        let new_name = format!("ROB-{}", rand::random_range(1000u32..10_000));
        match rename_computer(&new_name) {
            Ok(()) => log(format!("ComputerName -> {} (applies on reboot)", new_name)),
            Err(e) => log(format!("ComputerName rename FAILED: {}", e)),
        }
    }

    log("Spoof applied. REBOOT NOW -- EAC reads these at boot.".to_string());
    Ok(())
}

// --------------------------------- restore ----------------------------------

pub fn restore(log: &dyn Fn(String)) -> Result<(), String> {
    let path = find_existing_backup()
        .ok_or_else(|| "No backup file found -- nothing to restore.".to_string())?;
    let data =
        fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let bk: Snapshot =
        serde_json::from_str(&data).map_err(|e| format!("parse backup {}: {}", path.display(), e))?;
    log(format!("Restoring from backup: {}", path.display()));

    let live = scan(log).adapters;

    for a in &bk.adapters {
        if a.mac_address.trim().is_empty() {
            continue;
        }
        let by_id = a
            .id
            .as_deref()
            .filter(|g| !g.is_empty())
            .and_then(|g| {
                live.iter()
                    .find(|l| l.id.as_deref().map(|x| x.eq_ignore_ascii_case(g)).unwrap_or(false))
            });
        let target = by_id.or_else(|| live.iter().find(|l| l.name.eq_ignore_ascii_case(&a.name)));
        let Some(l) = target else {
            log(format!("MAC  {:<24} skipped (adapter not present)", a.name));
            continue;
        };
        let Some(guid) = l.id.as_deref().filter(|g| !g.is_empty()) else {
            continue;
        };
        let hex = a.mac_address.replace(['-', ':'], "").to_uppercase();
        match set_network_address(guid, &hex) {
            Ok(()) => {
                let how = restart_adapter(&l.name);
                log(format!(
                    "MAC  {:<24} -> {}  [{}]",
                    l.name,
                    a.mac_address.to_uppercase(),
                    how
                ));
            }
            Err(e) => log(format!("MAC  {:<24} FAILED: {}", l.name, e)),
        }
    }

    if !bk.machine_guid.is_empty() {
        reg_write_string(CRYPT_PATH, "MachineGuid", &bk.machine_guid)?;
        log(format!("MachineGuid -> {}", bk.machine_guid));
    }
    if !bk.product_id.is_empty() {
        reg_write_string(CV_PATH, "ProductId", &bk.product_id)?;
        log(format!("ProductId -> {}", bk.product_id));
    }
    if bk.install_date != 0 {
        reg_write_u32(CV_PATH, "InstallDate", bk.install_date)?;
        log(format!("InstallDate -> {}", bk.install_date));
    }
    if !bk.registered_owner.is_empty() {
        reg_write_string(CV_PATH, "RegisteredOwner", &bk.registered_owner)?;
    }
    if !bk.registered_organization.is_empty() {
        reg_write_string(CV_PATH, "RegisteredOrganization", &bk.registered_organization)?;
    }
    if !bk.registered_owner.is_empty() || !bk.registered_organization.is_empty() {
        log("RegisteredOwner/Org restored".to_string());
    }

    let current = std::env::var("COMPUTERNAME").unwrap_or_default();
    if !bk.computer_name.is_empty() && !bk.computer_name.eq_ignore_ascii_case(&current) {
        match rename_computer(&bk.computer_name) {
            Ok(()) => log(format!("ComputerName -> {} (applies on reboot)", bk.computer_name)),
            Err(e) => log(format!("ComputerName rename FAILED: {}", e)),
        }
    }

    match fs::remove_file(&path) {
        Ok(()) => log(format!("Backup consumed: {}", path.display())),
        Err(e) => log(format!("Could not remove backup {}: {}", path.display(), e)),
    }
    log("Restore complete. Reboot to apply fully.".to_string());
    Ok(())
}

fn rename_computer(name: &str) -> Result<(), String> {
    let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // 5 = ComputerNamePhysicalDnsHostname
    let ok = unsafe { SetComputerNameExW(5, w.as_ptr()) };
    if ok == 0 {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}
