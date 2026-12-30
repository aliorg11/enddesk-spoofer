// core.rs -- registry + adapter + backup/spoof/restore logic for EndDesk Spoofer.
// Target: Windows 10/11 x64. Write operations require an elevated process.
// Surface: adapter MAC override (NetworkAddress) + registry identifiers Windows
// exposes. Firmware-bound IDs are out of reach in user mode (kernel driver territory).
// All mechanism strings are compile-time obfuscated (obfstr) so the binary does not
// carry paths, value names, WMI queries or netsh arguments in plaintext.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use obfstr::{obfstr, obfstring};
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};
use winreg::enums::*;
use winreg::RegKey;
use wmi::WMIConnection;

fn cv_path() -> String {
    obfstring!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
}
fn crypt_path() -> String {
    obfstring!(r"SOFTWARE\Microsoft\Cryptography")
}
fn net_class_path() -> String {
    obfstring!(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}")
}
fn net_conn_path() -> String {
    obfstring!(r"SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}")
}
fn backup_name() -> String {
    obfstring!("hwid_backup.json")
}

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

#[derive(Clone, Debug, Default)]
pub struct AdapterInfo {
    pub name: String,
    pub id: Option<String>,
    pub interface_description: String,
    pub mac_address: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub timestamp: String,
    pub computer_name: String,
    pub machine_guid: String,
    pub product_id: String,
    pub adapters: Vec<AdapterInfo>,
    pub install_date: u32,
    pub registered_owner: String,
    pub registered_organization: String,
}

#[derive(Debug, Default)]
struct WmiNetAdapter {
    guid: Option<String>,
    mac_address: Option<String>,
    net_connection_id: Option<String>,
}

// Manual Deserialize so the WMI property names never sit in the binary as plaintext.
impl<'de> Deserialize<'de> for WmiNetAdapter {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct WmiVisitor;
        impl<'de> Visitor<'de> for WmiVisitor {
            type Value = WmiNetAdapter;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("WMI adapter row")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = WmiNetAdapter::default();
                while let Some(key) = map.next_key::<String>()? {
                    if key == obfstr!("GUID") {
                        out.guid = map.next_value()?;
                    } else if key == obfstr!("MACAddress") {
                        out.mac_address = map.next_value()?;
                    } else if key == obfstr!("NetConnectionID") {
                        out.net_connection_id = map.next_value()?;
                    } else {
                        let _: de::IgnoredAny = map.next_value()?;
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(WmiVisitor)
    }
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

// ---------------------------- backup JSON (custom) ----------------------------
// Built by hand with obfuscated key names. The on-disk shape stays compatible with
// the legacy PowerShell backup (PascalCase keys, unknown fields ignored).

pub fn snapshot_to_json(s: &Snapshot) -> Result<String, String> {
    let mut root = Map::new();
    root.insert(obfstring!("Timestamp"), Value::String(s.timestamp.clone()));
    root.insert(
        obfstring!("ComputerName"),
        Value::String(s.computer_name.clone()),
    );
    root.insert(
        obfstring!("MachineGuid"),
        Value::String(s.machine_guid.clone()),
    );
    root.insert(obfstring!("ProductId"), Value::String(s.product_id.clone()));

    let mut adapters = Vec::with_capacity(s.adapters.len());
    for a in &s.adapters {
        let mut m = Map::new();
        m.insert(obfstring!("Name"), Value::String(a.name.clone()));
        m.insert(
            obfstring!("Id"),
            a.id.clone().map(Value::String).unwrap_or(Value::Null),
        );
        m.insert(
            obfstring!("InterfaceDescription"),
            Value::String(a.interface_description.clone()),
        );
        m.insert(
            obfstring!("MacAddress"),
            Value::String(a.mac_address.clone()),
        );
        adapters.push(Value::Object(m));
    }
    root.insert(obfstring!("Adapters"), Value::Array(adapters));
    root.insert(obfstring!("InstallDate"), Value::from(s.install_date));
    root.insert(
        obfstring!("RegisteredOwner"),
        Value::String(s.registered_owner.clone()),
    );
    root.insert(
        obfstring!("RegisteredOrganization"),
        Value::String(s.registered_organization.clone()),
    );

    serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| format!("serialize: {}", e))
}

fn value_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn value_u32(v: &Value, key: &str) -> u32 {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as u32,
        Some(Value::String(s)) => s.trim().parse::<u32>().unwrap_or(0),
        _ => 0,
    }
}

fn snapshot_from_json(data: &str) -> Result<Snapshot, String> {
    let v: Value = serde_json::from_str(data).map_err(|e| format!("parse: {}", e))?;
    let mut s = Snapshot::default();
    s.timestamp = value_str(&v, obfstr!("Timestamp"));
    s.computer_name = value_str(&v, obfstr!("ComputerName"));
    s.machine_guid = value_str(&v, obfstr!("MachineGuid"));
    s.product_id = value_str(&v, obfstr!("ProductId"));
    s.install_date = value_u32(&v, obfstr!("InstallDate"));
    s.registered_owner = value_str(&v, obfstr!("RegisteredOwner"));
    s.registered_organization = value_str(&v, obfstr!("RegisteredOrganization"));

    if let Some(Value::Array(rows)) = v.get(obfstr!("Adapters")) {
        for row in rows {
            let mut a = AdapterInfo::default();
            a.name = value_str(row, obfstr!("Name"));
            let id = value_str(row, obfstr!("Id"));
            a.id = if id.is_empty() { None } else { Some(id) };
            a.interface_description = value_str(row, obfstr!("InterfaceDescription"));
            a.mac_address = value_str(row, obfstr!("MacAddress"));
            s.adapters.push(a);
        }
    }
    Ok(s)
}

// ------------------------------- backup paths -------------------------------

pub fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn app_backup_path() -> PathBuf {
    app_dir().join(backup_name())
}

/// Finds an existing backup: app dir first, then legacy folders next to the exe,
/// then the current working directory.
pub fn find_existing_backup() -> Option<PathBuf> {
    let dir = app_dir();
    let legacy = obfstring!("robrun-unban");
    let mut candidates = vec![dir.join(backup_name())];
    if let Some(p1) = dir.parent() {
        candidates.push(p1.join(legacy.as_str()).join(backup_name()));
        if let Some(p2) = p1.parent() {
            candidates.push(p2.join(legacy.as_str()).join(backup_name()));
        }
        candidates.push(p1.join(backup_name()));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(backup_name()));
        candidates.push(cwd.join(legacy.as_str()).join(backup_name()));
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
    let filters = [
        obfstring!("virtual"),
        obfstring!("loopback"),
        obfstring!("kernel debug"),
        obfstring!("wan miniport"),
        obfstring!("wintun"),
        obfstring!("openvpn data channel"),
    ];
    filters.iter().any(|p| d.contains(p.as_str()))
}

fn normalize_guid(s: &str) -> String {
    let t = s
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_uppercase();
    format!("{{{}}}", t)
}

fn connection_name(guid: &str) -> Option<String> {
    let path = format!(
        "{}\\{}\\{}",
        net_conn_path(),
        guid,
        obfstring!("Connection")
    );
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
        let query = obfstring!(
            "SELECT Name, NetConnectionID, GUID, MACAddress FROM Win32_NetworkAdapter WHERE GUID IS NOT NULL"
        );
        if let Ok(rows) = conn.raw_query::<WmiNetAdapter>(query) {
            for r in rows {
                if let Some(g) = &r.guid {
                    wmi_map.insert(normalize_guid(g), r);
                }
            }
        }
    }

    let mut out = Vec::new();
    let Ok(class) = hklm().open_subkey(net_class_path()) else {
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
        let Ok(guid_val) = sub.get_value::<String, _>(obfstr!("NetCfgInstanceId")) else {
            continue;
        };
        if guid_val.trim().is_empty() {
            continue;
        }
        let desc: String = sub
            .get_value(obfstr!("DriverDesc"))
            .unwrap_or_default();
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
        .open_subkey(net_class_path())
        .map_err(|e| e.to_string())?;
    for name in class.enum_keys().filter_map(|k| k.ok()) {
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(sub) = class.open_subkey(&name) else {
            continue;
        };
        let id: String = sub
            .get_value(obfstr!("NetCfgInstanceId"))
            .unwrap_or_default();
        if id.eq_ignore_ascii_case(adapter_guid) {
            let sub = class
                .open_subkey_with_flags(&name, KEY_SET_VALUE | KEY_QUERY_VALUE)
                .map_err(|e| e.to_string())?;
            sub.set_value(obfstr!("NetworkAddress"), &hex_mac.to_string())
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    Err(format!(
        "{} {}",
        obfstring!("adapter not found in class registry:"),
        adapter_guid
    ))
}

fn netsh_iface(name: &str, state: &str) -> Result<(), String> {
    let name_arg = format!("{}{}", obfstring!("name="), name);
    let admin_arg = format!("{}{}", obfstring!("admin="), state);
    let out = std::process::Command::new(obfstr!("netsh"))
        .args([
            obfstr!("interface"),
            obfstr!("set"),
            obfstr!("interface"),
            name_arg.as_str(),
            admin_arg.as_str(),
        ])
        .output()
        .map_err(|e| e.to_string())?;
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
    let _ = netsh_iface(name, obfstr!("disabled"));
    std::thread::sleep(std::time::Duration::from_millis(800));
    let mut last_err = String::new();
    for _ in 0..3 {
        match netsh_iface(name, obfstr!("enabled")) {
            Ok(()) => {
                std::thread::sleep(std::time::Duration::from_millis(600));
                return obfstring!("applied");
            }
            Err(e) => {
                last_err = e;
                std::thread::sleep(std::time::Duration::from_millis(700));
            }
        }
    }
    format!("{}: {}", obfstring!("enable failed"), last_err)
}

// --------------------------------- scanning ---------------------------------

fn read_registry() -> Snapshot {
    let mut s = Snapshot::default();
    if let Ok(cv) = hklm().open_subkey(cv_path()) {
        s.product_id = cv.get_value(obfstr!("ProductId")).unwrap_or_default();
        s.install_date = cv.get_value(obfstr!("InstallDate")).unwrap_or(0);
        s.registered_owner = cv
            .get_value(obfstr!("RegisteredOwner"))
            .unwrap_or_default();
        s.registered_organization = cv
            .get_value(obfstr!("RegisteredOrganization"))
            .unwrap_or_default();
    }
    if let Ok(ck) = hklm().open_subkey(crypt_path()) {
        s.machine_guid = ck.get_value(obfstr!("MachineGuid")).unwrap_or_default();
    }
    s.computer_name = std::env::var(obfstr!("COMPUTERNAME")).unwrap_or_default();
    s.timestamp = now_string();
    s
}

/// Full fingerprint snapshot: registry identifiers + spoofable adapters.
pub fn scan(log: &dyn Fn(String)) -> Snapshot {
    let mut snap = read_registry();
    let wmi = match WMIConnection::new() {
        Ok(w) => Some(w),
        Err(e) => {
            log(format!("{}: {}", obfstring!("WMI init failed"), e));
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
                    Ok(_) => log(format!(
                        "{} {}",
                        obfstring!("Imported existing backup:"),
                        found.display()
                    )),
                    Err(e) => log(format!(
                        "{} {}: {}",
                        obfstring!("Could not copy backup"),
                        found.display(),
                        e
                    )),
                }
            }
        } else {
            log(obfstring!("No backup found -- saving current identifiers..."));
            let snap = scan(log);
            let json = snapshot_to_json(&snap)?;
            fs::write(&bp, json)
                .map_err(|e| format!("{} {}: {}", obfstring!("write backup"), bp.display(), e))?;
            log(format!("{} {}", obfstring!("Backup written:"), bp.display()));
            pre_scanned = Some(snap);
        }
    } else {
        log(format!("{} {}", obfstring!("Backup kept:"), bp.display()));
    }

    let snap = pre_scanned.unwrap_or_else(|| scan(log));

    // 1. MAC addresses -- every spoofable adapter.
    if snap.adapters.is_empty() {
        log(obfstring!(
            "No spoofable network adapters found -- skipping MAC layer."
        ));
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
                    "{} {:<24} {} -> {}  [{}]",
                    obfstring!("MAC"),
                    a.name,
                    dash_or_na(&a.mac_address),
                    new_mac,
                    how
                ));
            }
            Err(e) => log(format!(
                "{} {:<24} {}: {}",
                obfstring!("MAC"),
                a.name,
                obfstring!("FAILED"),
                e
            )),
        }
    }

    // 2. MachineGuid -- fresh GUID.
    let new_guid = random_guid();
    reg_write_string(&crypt_path(), obfstr!("MachineGuid"), &new_guid)?;
    log(format!("{} -> {}", obfstring!("MachineGuid"), new_guid));

    // 3. ProductId -- fresh numeric id in valid format.
    let new_pid = random_product_id();
    reg_write_string(&cv_path(), obfstr!("ProductId"), &new_pid)?;
    log(format!("{} -> {}", obfstring!("ProductId"), new_pid));

    // 4. InstallDate -- plausible past timestamp (Unix seconds, 1 day..~3 years ago).
    let back = rand::random_range(86_400u32..94_608_000u32);
    let new_install = unix_now().saturating_sub(back);
    reg_write_u32(&cv_path(), obfstr!("InstallDate"), new_install)?;
    log(format!("{} -> {}", obfstring!("InstallDate"), new_install));

    // 5. RegisteredOwner / Organization -- fresh cosmetic identity.
    let owner = format!(
        "{}{}",
        obfstring!("Player"),
        rand::random_range(1000u32..100_000)
    );
    reg_write_string(&cv_path(), obfstr!("RegisteredOwner"), &owner)?;
    reg_write_string(&cv_path(), obfstr!("RegisteredOrganization"), &owner)?;
    log(format!("{} -> {}", obfstring!("RegisteredOwner/Org"), owner));

    // 6. Optional: computer name (applies on reboot).
    if rename_pc {
        let new_name = format!(
            "{}{}",
            obfstring!("DESK-"),
            rand::random_range(1000u32..10_000)
        );
        match rename_computer(&new_name) {
            Ok(()) => log(format!(
                "{} {} {}",
                obfstring!("ComputerName ->"),
                new_name,
                obfstring!("(applies on reboot)")
            )),
            Err(e) => log(format!(
                "{} {}",
                obfstring!("ComputerName rename FAILED:"),
                e
            )),
        }
    }

    log(obfstring!(
        "Spoof applied. REBOOT NOW -- EAC reads these at boot."
    ));
    Ok(())
}

// --------------------------------- restore ----------------------------------

pub fn restore(log: &dyn Fn(String)) -> Result<(), String> {
    let path = find_existing_backup()
        .ok_or_else(|| obfstring!("No backup file found -- nothing to restore."))?;
    let data = fs::read_to_string(&path)
        .map_err(|e| format!("{} {}: {}", obfstring!("read"), path.display(), e))?;
    let bk = snapshot_from_json(&data)
        .map_err(|e| format!("{} {}: {}", obfstring!("parse backup"), path.display(), e))?;
    log(format!(
        "{} {}",
        obfstring!("Restoring from backup:"),
        path.display()
    ));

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
                live.iter().find(|l| {
                    l.id.as_deref()
                        .map(|x| x.eq_ignore_ascii_case(g))
                        .unwrap_or(false)
                })
            });
        let target = by_id.or_else(|| live.iter().find(|l| l.name.eq_ignore_ascii_case(&a.name)));
        let Some(l) = target else {
            log(format!(
                "{} {:<24} {}",
                obfstring!("MAC"),
                a.name,
                obfstring!("skipped (adapter not present)")
            ));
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
                    "{} {:<24} -> {}  [{}]",
                    obfstring!("MAC"),
                    l.name,
                    a.mac_address.to_uppercase(),
                    how
                ));
            }
            Err(e) => log(format!(
                "{} {:<24} {}: {}",
                obfstring!("MAC"),
                l.name,
                obfstring!("FAILED"),
                e
            )),
        }
    }

    if !bk.machine_guid.is_empty() {
        reg_write_string(&crypt_path(), obfstr!("MachineGuid"), &bk.machine_guid)?;
        log(format!("{} -> {}", obfstring!("MachineGuid"), bk.machine_guid));
    }
    if !bk.product_id.is_empty() {
        reg_write_string(&cv_path(), obfstr!("ProductId"), &bk.product_id)?;
        log(format!("{} -> {}", obfstring!("ProductId"), bk.product_id));
    }
    if bk.install_date != 0 {
        reg_write_u32(&cv_path(), obfstr!("InstallDate"), bk.install_date)?;
        log(format!("{} -> {}", obfstring!("InstallDate"), bk.install_date));
    }
    if !bk.registered_owner.is_empty() {
        reg_write_string(&cv_path(), obfstr!("RegisteredOwner"), &bk.registered_owner)?;
    }
    if !bk.registered_organization.is_empty() {
        reg_write_string(
            &cv_path(),
            obfstr!("RegisteredOrganization"),
            &bk.registered_organization,
        )?;
    }
    if !bk.registered_owner.is_empty() || !bk.registered_organization.is_empty() {
        log(obfstring!("RegisteredOwner/Org restored"));
    }

    let current = std::env::var(obfstr!("COMPUTERNAME")).unwrap_or_default();
    if !bk.computer_name.is_empty() && !bk.computer_name.eq_ignore_ascii_case(&current) {
        match rename_computer(&bk.computer_name) {
            Ok(()) => log(format!(
                "{} {} {}",
                obfstring!("ComputerName ->"),
                bk.computer_name,
                obfstring!("(applies on reboot)")
            )),
            Err(e) => log(format!(
                "{} {}",
                obfstring!("ComputerName rename FAILED:"),
                e
            )),
        }
    }

    match fs::remove_file(&path) {
        Ok(()) => log(format!(
            "{} {}",
            obfstring!("Backup consumed:"),
            path.display()
        )),
        Err(e) => log(format!(
            "{} {}: {}",
            obfstring!("Could not remove backup"),
            path.display(),
            e
        )),
    }
    log(obfstring!("Restore complete. Reboot to apply fully."));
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
