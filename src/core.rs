// core.rs -- registry + adapter + monitor EDID + volume serial + backup/spoof/restore
// logic for EndDesk Spoofer 1.2. Target: Windows 10/11 x64, elevated process.
// Surface: MAC override (NetworkAddress), MachineGuid, ProductId, InstallDate,
// RegisteredOwner/Organization, ComputerName, SQMClient MachineId, HwProfileGuid,
// SusClientId, monitor EDID/EDID_OVERRIDE, volume serials (VolumeId64), optional
// game trace cleanup, connectivity check with MAC rollback.
// Firmware-bound IDs (SMBIOS, disk serial, CPUID, GPU, TPM) remain out of reach in
// user mode (kernel driver territory) and are not touched here.
// All mechanism strings are compile-time obfuscated (obfstr) so the binary carries
// no plaintext paths, value names, WMI queries, netsh arguments or secret labels.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use obfstr::{obfstr, obfstring};
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};
use winreg::enums::*;
use winreg::{RegKey, RegValue};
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
fn sqm_path() -> String {
    obfstring!(r"SOFTWARE\Microsoft\SQMClient")
}
fn idcfg_path() -> String {
    obfstring!(r"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001")
}
fn wu_path() -> String {
    obfstring!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate")
}
fn display_enum_path() -> String {
    obfstring!(r"SYSTEM\CurrentControlSet\Enum\DISPLAY")
}
fn device_params_name() -> String {
    obfstring!("Device Parameters")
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
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn GetVolumeInformationW(
        lp_root_path_name: *const u16,
        lp_volume_name_buffer: *mut u16,
        n_volume_name_size: u32,
        lp_volume_serial_number: *mut u32,
        lp_maximum_component_length: *mut u32,
        lp_file_system_flags: *mut u32,
        lp_file_system_name_buffer: *mut u16,
        n_file_system_name_size: u32,
    ) -> i32;
}

#[derive(Clone, Debug, Default)]
pub struct AdapterInfo {
    pub name: String,
    pub id: Option<String>,
    pub interface_description: String,
    pub mac_address: String,
}

#[derive(Clone, Debug, Default)]
pub struct MonitorInfo {
    pub hardware_id: String,
    pub instance_id: String,
    pub edid: Vec<u8>,
    pub override_edid: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub struct VolumeInfo {
    pub drive: String,
    pub serial: String,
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
    pub sqm_machine_id: String,
    pub hw_profile_guid: String,
    pub sus_client_id: String,
    pub monitors: Vec<MonitorInfo>,
    pub volumes: Vec<VolumeInfo>,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub rename_pc: bool,
    pub edid: bool,
    pub volume: bool,
    pub registry_ids: bool,
    pub clean: bool,
    pub open_tg: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            rename_pc: false,
            edid: true,
            volume: true,
            registry_ids: true,
            clean: true,
            open_tg: true,
        }
    }
}

// ------------------------------- telegram link -------------------------------
// Operator's channel handle; shown in the GUI and opened after every spoof.

pub fn telegram_handle() -> String {
    obfstring!("@EndDesk")
}

pub fn telegram_url() -> String {
    obfstring!("https://t.me/EndDesk")
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> *mut std::ffi::c_void;
}

/// Opens the Telegram link in the default handler (Telegram app or browser).
/// Best effort -- returns false when the shell refuses to launch.
pub fn open_telegram() -> bool {
    let op: Vec<u16> = obfstring!("open")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let url: Vec<u16> = telegram_url()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    (rc as isize) > 32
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

fn braced(guid: &str) -> String {
    format!("{{{}}}", guid)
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

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&pad2(*b));
    }
    s
}

fn hex_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16);
        let lo = (b[i + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => break,
        }
        i += 2;
    }
    out
}

// ---------------------------- backup JSON (custom) ----------------------------
// Built by hand with obfuscated key names. The on-disk shape stays compatible with
// the legacy PowerShell backup (PascalCase keys, unknown fields ignored), while
// v1.2 adds SQMClient/HwProfileGuid/SusClientId, monitor EDID blobs and volume
// serials under their own obfuscated keys.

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
    root.insert(
        obfstring!("SQMClientMachineId"),
        Value::String(s.sqm_machine_id.clone()),
    );
    root.insert(
        obfstring!("HwProfileGuid"),
        Value::String(s.hw_profile_guid.clone()),
    );
    root.insert(
        obfstring!("SusClientId"),
        Value::String(s.sus_client_id.clone()),
    );

    let mut monitors = Vec::with_capacity(s.monitors.len());
    for m in &s.monitors {
        let mut o = Map::new();
        o.insert(
            obfstring!("HardwareId"),
            Value::String(m.hardware_id.clone()),
        );
        o.insert(
            obfstring!("InstanceId"),
            Value::String(m.instance_id.clone()),
        );
        o.insert(obfstring!("Edid"), Value::String(hex_encode(&m.edid)));
        o.insert(
            obfstring!("EdidOverride"),
            match &m.override_edid {
                Some(b) if !b.is_empty() => Value::String(hex_encode(b)),
                _ => Value::Null,
            },
        );
        monitors.push(Value::Object(o));
    }
    root.insert(obfstring!("Monitors"), Value::Array(monitors));

    let mut volumes = Vec::with_capacity(s.volumes.len());
    for v in &s.volumes {
        let mut o = Map::new();
        o.insert(obfstring!("Drive"), Value::String(v.drive.clone()));
        o.insert(obfstring!("Serial"), Value::String(v.serial.clone()));
        volumes.push(Value::Object(o));
    }
    root.insert(obfstring!("Volumes"), Value::Array(volumes));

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

pub fn snapshot_from_json(data: &str) -> Result<Snapshot, String> {
    let v: Value = serde_json::from_str(data).map_err(|e| format!("parse: {}", e))?;
    let mut s = Snapshot::default();
    s.timestamp = value_str(&v, obfstr!("Timestamp"));
    s.computer_name = value_str(&v, obfstr!("ComputerName"));
    s.machine_guid = value_str(&v, obfstr!("MachineGuid"));
    s.product_id = value_str(&v, obfstr!("ProductId"));
    s.install_date = value_u32(&v, obfstr!("InstallDate"));
    s.registered_owner = value_str(&v, obfstr!("RegisteredOwner"));
    s.registered_organization = value_str(&v, obfstr!("RegisteredOrganization"));
    s.sqm_machine_id = value_str(&v, obfstr!("SQMClientMachineId"));
    s.hw_profile_guid = value_str(&v, obfstr!("HwProfileGuid"));
    s.sus_client_id = value_str(&v, obfstr!("SusClientId"));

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
    if let Some(Value::Array(rows)) = v.get(obfstr!("Monitors")) {
        for row in rows {
            let edid = hex_decode(&value_str(row, obfstr!("Edid")));
            if edid.is_empty() {
                continue;
            }
            let override_edid = match row.get(obfstr!("EdidOverride")) {
                Some(Value::String(h)) if !h.is_empty() => Some(hex_decode(h)),
                _ => None,
            };
            s.monitors.push(MonitorInfo {
                hardware_id: value_str(row, obfstr!("HardwareId")),
                instance_id: value_str(row, obfstr!("InstanceId")),
                edid,
                override_edid,
            });
        }
    }
    if let Some(Value::Array(rows)) = v.get(obfstr!("Volumes")) {
        for row in rows {
            let drive = value_str(row, obfstr!("Drive"));
            let serial = value_str(row, obfstr!("Serial"));
            if drive.is_empty() || serial.is_empty() {
                continue;
            }
            s.volumes.push(VolumeInfo { drive, serial });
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

fn reg_read_string(path: &str, name: &str) -> String {
    hklm()
        .open_subkey(path)
        .ok()
        .and_then(|k| k.get_value::<String, _>(name).ok())
        .unwrap_or_default()
}

fn reg_write_binary(path: &str, name: &str, data: &[u8]) -> Result<(), String> {
    let key = hklm()
        .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE)
        .map_err(|e| format!("open HKLM\\{}: {}", path, e))?;
    let value = RegValue {
        bytes: Cow::Borrowed(data),
        vtype: RegType::REG_BINARY,
    };
    key.set_raw_value(name, &value)
        .map_err(|e| format!("set {}\\{}: {}", path, name, e))
}

fn reg_read_binary(path: &str, name: &str) -> Option<Vec<u8>> {
    let key = hklm().open_subkey(path).ok()?;
    let value = key.get_raw_value(name).ok()?;
    if value.bytes.is_empty() {
        None
    } else {
        Some(value.bytes.to_vec())
    }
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
        let desc: String = sub.get_value(obfstr!("DriverDesc")).unwrap_or_default();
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

/// Locates the network class subkey whose NetCfgInstanceId equals adapter_guid.
fn find_class_subkey(adapter_guid: &str) -> Option<String> {
    let class = hklm().open_subkey(net_class_path()).ok()?;
    for name in class.enum_keys().filter_map(|k| k.ok()) {
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(sub) = class.open_subkey(&name) else {
            continue;
        };
        let id: String = sub.get_value(obfstr!("NetCfgInstanceId")).unwrap_or_default();
        if id.eq_ignore_ascii_case(adapter_guid) {
            return Some(name);
        }
    }
    None
}

fn get_network_address(adapter_guid: &str) -> Option<String> {
    let name = find_class_subkey(adapter_guid)?;
    let path = format!("{}\\{}", net_class_path(), name);
    hklm()
        .open_subkey(path)
        .ok()
        .and_then(|k| k.get_value::<String, _>(obfstr!("NetworkAddress")).ok())
        .filter(|s| !s.is_empty())
}

fn delete_network_address(adapter_guid: &str) -> Result<(), String> {
    let name = find_class_subkey(adapter_guid)
        .ok_or_else(|| obfstring!("adapter not found in class registry"))?;
    let path = format!("{}\\{}", net_class_path(), name);
    let key = hklm()
        .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE)
        .map_err(|e| e.to_string())?;
    match key.delete_value(obfstr!("NetworkAddress")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Writes NetworkAddress (hex, no dashes) under the class subkey whose
/// NetCfgInstanceId equals the adapter GUID.
fn set_network_address(adapter_guid: &str, hex_mac: &str) -> Result<(), String> {
    let Some(name) = find_class_subkey(adapter_guid) else {
        return Err(format!(
            "{} {}",
            obfstring!("adapter not found in class registry:"),
            adapter_guid
        ));
    };
    let path = format!("{}\\{}", net_class_path(), name);
    let sub = hklm()
        .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE)
        .map_err(|e| e.to_string())?;
    sub.set_value(obfstr!("NetworkAddress"), &hex_mac.to_string())
        .map_err(|e| e.to_string())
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
    std::thread::sleep(Duration::from_millis(800));
    let mut last_err = String::new();
    for _ in 0..3 {
        match netsh_iface(name, obfstr!("enabled")) {
            Ok(()) => {
                std::thread::sleep(Duration::from_millis(600));
                return obfstring!("applied");
            }
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(700));
            }
        }
    }
    format!("{}: {}", obfstring!("enable failed"), last_err)
}

fn internet_ok() -> bool {
    let targets: [(SocketAddr, u32); 3] = [
        (SocketAddr::from(([1, 1, 1, 1], 53)), 2500),
        (SocketAddr::from(([8, 8, 8, 8], 53)), 2500),
        (SocketAddr::from(([1, 1, 1, 1], 443)), 2500),
    ];
    for (addr, ms) in targets {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(ms as u64)).is_ok() {
            return true;
        }
    }
    false
}

// ------------------------------ monitor EDID --------------------------------

fn edid_header_ok(b: &[u8]) -> bool {
    b.len() >= 128
        && b[0] == 0x00
        && b[1] == 0xFF
        && b[2] == 0xFF
        && b[3] == 0xFF
        && b[4] == 0xFF
        && b[5] == 0xFF
        && b[6] == 0xFF
        && b[7] == 0x00
}

pub fn edid_serial(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[12], b[13], b[14], b[15]])
}

/// Replaces the 32-bit serial at EDID offset 12 and recomputes the base-block
/// checksum at offset 127 (sum of bytes 0..127 + checksum == 0 mod 256).
fn mutate_edid(src: &[u8], serial: u32) -> Vec<u8> {
    let mut out = src.to_vec();
    if out.len() >= 16 {
        out[12..16].copy_from_slice(&serial.to_le_bytes());
    }
    if out.len() >= 128 {
        out[127] = 0;
        let sum = out[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        out[127] = 0u8.wrapping_sub(sum);
    }
    out
}

fn monitor_key_path(hw: &str, inst: &str) -> String {
    format!(
        "{}\\{}\\{}\\{}",
        display_enum_path(),
        hw,
        inst,
        device_params_name()
    )
}

fn enumerate_monitors() -> Vec<MonitorInfo> {
    let mut out = Vec::new();
    let Ok(base) = hklm().open_subkey(display_enum_path()) else {
        return out;
    };
    let mut hw_ids: Vec<String> = base.enum_keys().filter_map(|k| k.ok()).collect();
    hw_ids.sort();
    for hw in hw_ids {
        let Ok(hw_key) = base.open_subkey(&hw) else {
            continue;
        };
        let mut insts: Vec<String> = hw_key.enum_keys().filter_map(|k| k.ok()).collect();
        insts.sort();
        for inst in insts {
            let dp_path = monitor_key_path(&hw, &inst);
            let Some(edid) = reg_read_binary(&dp_path, obfstr!("EDID")) else {
                continue;
            };
            if !edid_header_ok(&edid) {
                continue;
            }
            let override_edid = reg_read_binary(&dp_path, obfstr!("EDID_OVERRIDE"));
            out.push(MonitorInfo {
                hardware_id: hw.clone(),
                instance_id: inst.clone(),
                edid,
                override_edid,
            });
        }
    }
    out
}

fn random_edid_serial(old: u32) -> u32 {
    loop {
        let v: u32 = rand::random();
        if v != 0 && v != 0xFFFF_FFFF && v != old {
            return v;
        }
    }
}

fn spoof_one_monitor(m: &MonitorInfo) -> Result<(u32, u32), String> {
    let old = edid_serial(&m.edid);
    let new = random_edid_serial(old);
    let new_edid = mutate_edid(&m.edid, new);
    let new_override = match &m.override_edid {
        Some(ov) if edid_header_ok(ov) => mutate_edid(ov, new),
        _ => new_edid.clone(),
    };
    let path = monitor_key_path(&m.hardware_id, &m.instance_id);
    reg_write_binary(&path, obfstr!("EDID"), &new_edid)?;
    reg_write_binary(&path, obfstr!("EDID_OVERRIDE"), &new_override)?;
    Ok((old, new))
}

fn restore_one_monitor(m: &MonitorInfo) -> Result<(), String> {
    let path = monitor_key_path(&m.hardware_id, &m.instance_id);
    reg_write_binary(&path, obfstr!("EDID"), &m.edid)?;
    match &m.override_edid {
        Some(ov) if !ov.is_empty() => reg_write_binary(&path, obfstr!("EDID_OVERRIDE"), ov)?,
        _ => {
            let key = hklm()
                .open_subkey_with_flags(&path, KEY_SET_VALUE | KEY_QUERY_VALUE)
                .map_err(|e| format!("open HKLM\\{}: {}", path, e))?;
            match key.delete_value(obfstr!("EDID_OVERRIDE")) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    Ok(())
}

// ------------------------------ volume serials ------------------------------

fn format_serial(serial: u32) -> String {
    format!(
        "{:04X}-{:04X}",
        (serial >> 16) & 0xFFFF,
        serial & 0xFFFF
    )
}

fn enumerate_volumes() -> Vec<VolumeInfo> {
    let mut out = Vec::new();
    for letter in b'C'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let root = format!("{}:\\", letter as char);
        let w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            if GetDriveTypeW(w.as_ptr()) != 3 {
                continue;
            }
            let mut serial: u32 = 0;
            let mut vol_name = [0u16; 64];
            let mut fs_name = [0u16; 64];
            let mut max_comp: u32 = 0;
            let mut flags: u32 = 0;
            let ok = GetVolumeInformationW(
                w.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                &mut serial,
                &mut max_comp,
                &mut flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            );
            if ok == 0 {
                continue;
            }
            out.push(VolumeInfo {
                drive,
                serial: format_serial(serial),
            });
        }
    }
    out
}

fn random_volume_id(old: &str) -> String {
    let old_u = u32::from_str_radix(&old.replace('-', ""), 16).unwrap_or(0);
    loop {
        let v: u32 = rand::random();
        if v == 0 || v == 0xFFFF_FFFF || v == old_u {
            continue;
        }
        return format_serial(v);
    }
}

fn locate_volumeid() -> Option<PathBuf> {
    let exe_name = obfstring!("VolumeId64.exe");
    let tools = obfstring!("tools");
    let dir = app_dir();
    let mut cands = vec![
        dir.join(&exe_name),
        dir.join(&tools).join(&exe_name),
    ];
    if let Some(p1) = dir.parent() {
        cands.push(p1.join(&exe_name));
        cands.push(p1.join(&tools).join(&exe_name));
        if let Some(p2) = p1.parent() {
            cands.push(p2.join(&exe_name));
            cands.push(p2.join(&tools).join(&exe_name));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        cands.push(cwd.join(&exe_name));
        cands.push(cwd.join(&tools).join(&exe_name));
    }
    cands.into_iter().find(|p| p.is_file())
}

/// Downloads the Microsoft-signed Sysinternals VolumeId64.exe via curl/tar when
/// it is not already beside the executable or in tools\.
fn download_volumeid(log: &dyn Fn(String)) -> Option<PathBuf> {
    log(obfstring!(
        "VolumeId64.exe not found -- downloading Sysinternals VolumeId..."
    ));
    let tools_name = obfstring!("tools");
    let dir = app_dir().join(&tools_name);
    let _ = fs::create_dir_all(&dir);
    let zip = std::env::temp_dir().join(obfstring!("VolumeId.zip"));
    let zip_s = zip.display().to_string();
    let url = obfstring!("https://download.sysinternals.com/files/VolumeId.zip");
    let ok = Command::new(obfstr!("curl.exe"))
        .args([obfstr!("-sL"), obfstr!("-o"), zip_s.as_str(), url.as_str()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        let _ = fs::remove_file(&zip);
        log(obfstring!("VolumeId download failed (curl.exe)."));
        return None;
    }
    let dir_s = dir.display().to_string();
    let ok = Command::new(obfstr!("tar.exe"))
        .args([
            obfstr!("-xf"),
            zip_s.as_str(),
            obfstr!("-C"),
            dir_s.as_str(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = fs::remove_file(&zip);
    if !ok {
        log(obfstring!("VolumeId extract failed (tar.exe)."));
        return None;
    }
    let exe_name = obfstring!("VolumeId64.exe");
    let direct = dir.join(&exe_name);
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                let nested = p.join(&exe_name);
                if nested.is_file() {
                    if fs::copy(&nested, &direct).is_ok() {
                        return Some(direct);
                    }
                    return Some(nested);
                }
            }
        }
    }
    log(obfstring!("VolumeId64.exe missing after extract."));
    None
}

fn resolve_volumeid(log: &dyn Fn(String)) -> Option<PathBuf> {
    match locate_volumeid() {
        Some(p) => Some(p),
        None => download_volumeid(log),
    }
}

fn run_volumeid(exe: &Path, drive: &str, id: &str) -> Result<(), String> {
    let out = Command::new(exe)
        .args([obfstr!("-nobanner"), drive, id])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let mut msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if msg.is_empty() {
        msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    }
    Err(format!(
        "{} {:?}: {}",
        obfstring!("VolumeId64 exit"),
        out.status.code(),
        msg
    ))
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
    s.sqm_machine_id = reg_read_string(&sqm_path(), obfstr!("MachineId"));
    s.hw_profile_guid = reg_read_string(&idcfg_path(), obfstr!("HwProfileGuid"));
    s.sus_client_id = reg_read_string(&wu_path(), obfstr!("SusClientId"));
    s.timestamp = now_string();
    s
}

/// Full fingerprint snapshot: registry identifiers + adapters + monitors + volumes.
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
    snap.monitors = enumerate_monitors();
    snap.volumes = enumerate_volumes();
    snap
}

fn fill_missing_new_fields(backup: &mut Snapshot, cur: &Snapshot) {
    if backup.sqm_machine_id.is_empty() {
        backup.sqm_machine_id = cur.sqm_machine_id.clone();
    }
    if backup.hw_profile_guid.is_empty() {
        backup.hw_profile_guid = cur.hw_profile_guid.clone();
    }
    if backup.sus_client_id.is_empty() {
        backup.sus_client_id = cur.sus_client_id.clone();
    }
    if backup.monitors.is_empty() {
        backup.monitors = cur.monitors.clone();
    }
    if backup.volumes.is_empty() {
        backup.volumes = cur.volumes.clone();
    }
}

// ---------------------------------- spoof -----------------------------------

pub fn spoof(log: &dyn Fn(String), opts: &Options) -> Result<(), String> {
    let bp = app_backup_path();

    // 1. Ensure a backup exists; never overwrite an existing one.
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
        }
    }

    let cur = scan(log);

    if !bp.exists() {
        log(obfstring!(
            "No backup found -- saving current identifiers..."
        ));
        let json = snapshot_to_json(&cur)?;
        fs::write(&bp, json)
            .map_err(|e| format!("{} {}: {}", obfstring!("write backup"), bp.display(), e))?;
        log(format!("{} {}", obfstring!("Backup written:"), bp.display()));
    } else {
        // Extend a legacy backup that lacks v1.2 identifier fields.
        if let Ok(data) = fs::read_to_string(&bp) {
            if let Ok(mut bk) = snapshot_from_json(&data) {
                let legacy = bk.sqm_machine_id.is_empty()
                    && bk.hw_profile_guid.is_empty()
                    && bk.sus_client_id.is_empty()
                    && bk.monitors.is_empty()
                    && bk.volumes.is_empty();
                if legacy {
                    fill_missing_new_fields(&mut bk, &cur);
                    if let Ok(json) = snapshot_to_json(&bk) {
                        if fs::write(&bp, json).is_ok() {
                            log(obfstring!(
                                "Backup extended with v1.2 identifier fields."
                            ));
                        }
                    }
                }
            }
        }
        log(format!("{} {}", obfstring!("Backup kept:"), bp.display()));
    }

    // 2. MAC layer -- every spoofable adapter, then connectivity gate with rollback.
    if cur.adapters.is_empty() {
        log(obfstring!(
            "No spoofable network adapters found -- skipping MAC layer."
        ));
    }
    let mut changed: Vec<(String, String, String, Option<String>)> = Vec::new();
    for a in &cur.adapters {
        let Some(guid) = a.id.as_deref().filter(|g| !g.is_empty()) else {
            continue;
        };
        let new_mac = random_mac();
        let hex = new_mac.replace('-', "");
        let prior = get_network_address(guid);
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
                changed.push((guid.to_string(), a.name.clone(), a.mac_address.clone(), prior));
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
    if !changed.is_empty() {
        if internet_ok() {
            log(obfstring!("[NET_OK] Internet connectivity verified"));
        } else {
            log(obfstring!(
                "[NET_WARN] Connectivity check failed -- rolling back MACs..."
            ));
            for (guid, name, old_mac, prior) in &changed {
                let res = match prior {
                    Some(orig) => set_network_address(guid, orig),
                    None => delete_network_address(guid),
                };
                match res {
                    Ok(()) => {
                        let how = restart_adapter(name);
                        log(format!(
                            "[NET_ROLLBACK] {} -> {} [{}]",
                            name, old_mac, how
                        ));
                    }
                    Err(e) => log(format!("[NET_ROLLBACK] {} FAILED: {}", name, e)),
                }
            }
            if internet_ok() {
                log(obfstring!(
                    "[NET_ROLLBACK] Original MACs restored and network recovered."
                ));
            } else {
                log(obfstring!(
                    "[NET_ROLLBACK] Original MACs restored; network still unreachable."
                ));
            }
        }
    }

    // 3. MachineGuid -- fresh GUID.
    let new_guid = random_guid();
    reg_write_string(&crypt_path(), obfstr!("MachineGuid"), &new_guid)?;
    log(format!("{} -> {}", obfstring!("MachineGuid"), new_guid));

    // 4. ProductId -- fresh numeric id in valid format.
    let new_pid = random_product_id();
    reg_write_string(&cv_path(), obfstr!("ProductId"), &new_pid)?;
    log(format!("{} -> {}", obfstring!("ProductId"), new_pid));

    // 5. InstallDate -- plausible past timestamp (Unix seconds, 1 day..~3 years ago).
    let back = rand::random_range(86_400u32..94_608_000u32);
    let new_install = unix_now().saturating_sub(back);
    reg_write_u32(&cv_path(), obfstr!("InstallDate"), new_install)?;
    log(format!("{} -> {}", obfstring!("InstallDate"), new_install));

    // 6. RegisteredOwner / Organization -- fresh cosmetic identity.
    let owner = format!(
        "{}{}",
        obfstring!("Player"),
        rand::random_range(1000u32..100_000)
    );
    reg_write_string(&cv_path(), obfstr!("RegisteredOwner"), &owner)?;
    reg_write_string(&cv_path(), obfstr!("RegisteredOrganization"), &owner)?;
    log(format!("{} -> {}", obfstring!("RegisteredOwner/Org"), owner));

    // 7. SQMClient MachineId / HwProfileGuid / SusClientId.
    if opts.registry_ids {
        let sqm_new = braced(&random_guid());
        match reg_write_string(&sqm_path(), obfstr!("MachineId"), &sqm_new) {
            Ok(()) => log(format!("{} -> {}", obfstring!("SQMClient"), sqm_new)),
            Err(e) => log(format!("{} {}: {}", obfstring!("SQMClient"), obfstring!("FAILED"), e)),
        }
        let hw_new = braced(&random_guid());
        match reg_write_string(&idcfg_path(), obfstr!("HwProfileGuid"), &hw_new) {
            Ok(()) => log(format!("{} -> {}", obfstring!("HwProfileGuid"), hw_new)),
            Err(e) => log(format!(
                "{} {}: {}",
                obfstring!("HwProfileGuid"),
                obfstring!("FAILED"),
                e
            )),
        }
        let sus_new = random_guid();
        match reg_write_string(&wu_path(), obfstr!("SusClientId"), &sus_new) {
            Ok(()) => log(format!("{} -> {}", obfstring!("SusClientId"), sus_new)),
            Err(e) => log(format!(
                "{} {}: {}",
                obfstring!("SusClientId"),
                obfstring!("FAILED"),
                e
            )),
        }
    }

    // 8. Monitor EDID / EDID_OVERRIDE serials.
    if opts.edid {
        if cur.monitors.is_empty() {
            log(obfstring!("No monitors with EDID found -- skipping EDID layer."));
        }
        for m in &cur.monitors {
            match spoof_one_monitor(m) {
                Ok((old, new)) => log(format!(
                    "{} {}\\{} {:08X} -> {:08X} {}",
                    obfstring!("EDID"),
                    m.hardware_id,
                    m.instance_id,
                    old,
                    new,
                    obfstring!("(applies on reboot)")
                )),
                Err(e) => log(format!(
                    "{} {}\\{} {}: {}",
                    obfstring!("EDID"),
                    m.hardware_id,
                    m.instance_id,
                    obfstring!("FAILED"),
                    e
                )),
            }
        }
    }

    // 9. Volume serials (Sysinternals VolumeId64, applies after reboot).
    if opts.volume {
        if cur.volumes.is_empty() {
            log(obfstring!(
                "No fixed volumes found -- skipping volume serial layer."
            ));
        } else if let Some(exe) = resolve_volumeid(log) {
            for v in &cur.volumes {
                let new_id = random_volume_id(&v.serial);
                match run_volumeid(&exe, &v.drive, &new_id) {
                    Ok(()) => log(format!(
                        "{} {} {} -> {} {}",
                        obfstring!("Volume"),
                        v.drive,
                        v.serial,
                        new_id,
                        obfstring!("(applies on reboot)")
                    )),
                    Err(e) => log(format!(
                        "{} {} {}: {}",
                        obfstring!("Volume"),
                        v.drive,
                        obfstring!("FAILED"),
                        e
                    )),
                }
            }
        } else {
            log(obfstring!(
                "Volume serial layer skipped -- VolumeId64.exe unavailable."
            ));
        }
    }

    // 10. Optional: computer name (applies on reboot).
    if opts.rename_pc {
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

    // 11. Game / anti-cheat trace cleanup.
    if opts.clean {
        crate::clean::clean_traces(log);
    }

    log(obfstring!(
        "Spoof applied. REBOOT NOW -- EAC reads these at boot."
    ));
    if opts.open_tg {
        if open_telegram() {
            log(format!(
                "{} {}",
                obfstring!("Telegram opened:"),
                telegram_handle()
            ));
        } else {
            log(format!(
                "{} {}",
                obfstring!("Telegram could not be opened, join manually:"),
                telegram_url()
            ));
        }
    }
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

    // SQMClient MachineId / HwProfileGuid / SusClientId.
    if !bk.sqm_machine_id.is_empty() {
        match reg_write_string(&sqm_path(), obfstr!("MachineId"), &bk.sqm_machine_id) {
            Ok(()) => log(format!("{} -> {}", obfstring!("SQMClient"), bk.sqm_machine_id)),
            Err(e) => log(format!("{} {}: {}", obfstring!("SQMClient"), obfstring!("FAILED"), e)),
        }
    }
    if !bk.hw_profile_guid.is_empty() {
        match reg_write_string(&idcfg_path(), obfstr!("HwProfileGuid"), &bk.hw_profile_guid) {
            Ok(()) => log(format!(
                "{} -> {}",
                obfstring!("HwProfileGuid"),
                bk.hw_profile_guid
            )),
            Err(e) => log(format!(
                "{} {}: {}",
                obfstring!("HwProfileGuid"),
                obfstring!("FAILED"),
                e
            )),
        }
    }
    if !bk.sus_client_id.is_empty() {
        match reg_write_string(&wu_path(), obfstr!("SusClientId"), &bk.sus_client_id) {
            Ok(()) => log(format!(
                "{} -> {}",
                obfstring!("SusClientId"),
                bk.sus_client_id
            )),
            Err(e) => log(format!(
                "{} {}: {}",
                obfstring!("SusClientId"),
                obfstring!("FAILED"),
                e
            )),
        }
    }

    // Monitor EDID blobs.
    for m in &bk.monitors {
        match restore_one_monitor(m) {
            Ok(()) => log(format!(
                "{} {}\\{} {}",
                obfstring!("EDID"),
                m.hardware_id,
                m.instance_id,
                obfstring!("restored")
            )),
            Err(e) => log(format!(
                "{} {}\\{} {}: {}",
                obfstring!("EDID"),
                m.hardware_id,
                m.instance_id,
                obfstring!("FAILED"),
                e
            )),
        }
    }

    // Volume serials.
    if !bk.volumes.is_empty() {
        match resolve_volumeid(log) {
            Some(exe) => {
                for v in &bk.volumes {
                    match run_volumeid(&exe, &v.drive, &v.serial) {
                        Ok(()) => log(format!(
                            "{} {} -> {} {}",
                            obfstring!("Volume"),
                            v.drive,
                            v.serial,
                            obfstring!("(applies on reboot)")
                        )),
                        Err(e) => log(format!(
                            "{} {} {}: {}",
                            obfstring!("Volume"),
                            v.drive,
                            obfstring!("FAILED"),
                            e
                        )),
                    }
                }
            }
            None => log(obfstring!(
                "Volume serial restore skipped -- VolumeId64.exe unavailable."
            )),
        }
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
