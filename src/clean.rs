// clean.rs -- game / anti-cheat trace cleaner for EndDesk Spoofer 1.2 (user mode).
// Removes known ROB RUN / Kefir / EAC / EOS / launcher trace folders, matches
// Prefetch / Recent / BAM entries against game tokens, wipes the Diagnosis cache,
// clears EAC EOS attestation and flushes the DNS cache. Best effort: missing
// paths are ignored, access errors are logged, nothing here requires a reboot.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use obfstr::{obfstr, obfstring};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE};

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var(var).ok().map(PathBuf::from)
}

fn game_tokens() -> Vec<String> {
    vec![
        obfstring!("rob run"),
        obfstring!("robrun"),
        obfstring!("kefir"),
        obfstring!("easyanticheat"),
        obfstring!("eac"),
        obfstring!("eos"),
    ]
}

fn matches_game(name: &str, tokens: &[String]) -> bool {
    let l = name.to_lowercase();
    tokens.iter().any(|t| l.contains(t.as_str()))
}

fn remove_any(p: &Path) -> Result<bool, std::io::Error> {
    if fs::symlink_metadata(p).is_err() {
        return Ok(false);
    }
    if p.is_dir() {
        fs::remove_dir_all(p)?;
    } else {
        fs::remove_file(p)?;
    }
    Ok(true)
}

fn clean_dir(p: &Path, log: &dyn Fn(String)) -> usize {
    match remove_any(p) {
        Ok(true) => {
            log(format!("{} {}", obfstring!("[CLEANED_DIR]"), p.display()));
            1
        }
        Ok(false) => 0,
        Err(e) => {
            log(format!("{} {}: {}", obfstring!("[CLEAN_SKIP]"), p.display(), e));
            0
        }
    }
}

fn clean_file(p: &Path, log: &dyn Fn(String)) -> usize {
    match remove_any(p) {
        Ok(true) => {
            log(format!("{} {}", obfstring!("[CLEANED_FILE]"), p.display()));
            1
        }
        Ok(false) => 0,
        Err(e) => {
            log(format!("{} {}: {}", obfstring!("[CLEAN_SKIP]"), p.display(), e));
            0
        }
    }
}

fn clean_children(dir: &Path, log: &dyn Fn(String)) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0;
    for e in rd.flatten() {
        let p = e.path();
        match remove_any(&p) {
            Ok(true) => n += 1,
            Ok(false) => {}
            Err(_) => {}
        }
    }
    if n > 0 {
        log(format!(
            "{} {} ({})",
            obfstring!("[CLEANED_DIR]"),
            dir.display(),
            n
        ));
    }
    n
}

fn clean_paths(log: &dyn Fn(String)) -> usize {
    log(obfstring!(
        "[Cleaner] Cleaning game, launcher & system telemetry roots..."
    ));
    let mut n = 0usize;

    let local = env_dir(&obfstring!("LOCALAPPDATA"));
    let roaming = env_dir(&obfstring!("APPDATA"));
    let profile = env_dir(&obfstring!("USERPROFILE"));
    let temp = Some(std::env::temp_dir());
    let programdata = env_dir(&obfstring!("PROGRAMDATA"));
    let pf86 = env_dir(&obfstring!("ProgramFiles(x86)"));

    // --- directories ---
    let mut dirs: Vec<PathBuf> = Vec::new();

    if let Some(l) = &local {
        dirs.push(l.join(obfstring!("RobRunLocal")));
        dirs.push(
            l.join(obfstring!("Dados de Aplicativos"))
                .join(obfstring!("RobRunLocal")),
        );
        dirs.push(l.join(obfstring!("Steam")));
        dirs.push(l.join(obfstring!("EasyAntiCheat")));
        dirs.push(l.join(obfstring!("Unity")));
        dirs.push(l.join(obfstring!("EpicOnlineServices")));
        dirs.push(
            l.join(obfstring!("EpicGamesLauncher"))
                .join(obfstring!("Saved"))
                .join(obfstring!("Logs")),
        );
        dirs.push(
            l.join(obfstring!("FiveM"))
                .join(obfstring!("FiveM.app"))
                .join(obfstring!("data"))
                .join(obfstring!("nui-storage")),
        );
        dirs.push(l.join(obfstring!("Activision")));
        dirs.push(l.join(obfstring!("FortniteGame")).join(obfstring!("Saved")));
    }
    if let Some(r) = &roaming {
        dirs.push(r.join(obfstring!("EasyAntiCheat")));
        dirs.push(
            r.join(obfstring!("Epic"))
                .join(obfstring!("EpicOnlineServices"))
                .join(obfstring!("MainService"))
                .join(obfstring!("Logs")),
        );
    }
    if let Some(p) = &profile {
        dirs.push(
            p.join(obfstring!("AppData"))
                .join(obfstring!("LocalLow"))
                .join(obfstring!("Kefir"))
                .join(obfstring!("ROB RUN")),
        );
        dirs.push(
            p.join(obfstring!("AppData"))
                .join(obfstring!("LocalLow"))
                .join(obfstring!("Unity"))
                .join(obfstring!("Kefir_ROB RUN")),
        );
        dirs.push(
            p.join(obfstring!("AppData"))
                .join(obfstring!("LocalLow"))
                .join(obfstring!("DefaultCompany"))
                .join(obfstring!("CH13 Rest Stop")),
        );
    }
    if let Some(t) = &temp {
        dirs.push(t.join(obfstring!("Kefir")));
    }
    if let Some(pd) = &programdata {
        dirs.push(pd.join(obfstring!("AntiCheatExpert")));
        dirs.push(pd.join(obfstring!("Epic")));
    }
    if let Some(pf) = &pf86 {
        dirs.push(pf.join(obfstring!("EasyAntiCheat_EOS")));
        dirs.push(
            pf.join(obfstring!("Steam"))
                .join(obfstring!("dumps")),
        );
        dirs.push(
            pf.join(obfstring!("Call of Duty"))
                .join(obfstring!("_retail_"))
                .join(obfstring!("cod24")),
        );
    }

    for d in &dirs {
        n += clean_dir(d, log);
    }

    // --- individual files ---
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(l) = &local {
        files.push(
            l.join(obfstring!("FiveM"))
                .join(obfstring!("FiveM.app"))
                .join(obfstring!("discord.dll")),
        );
        files.push(
            l.join(obfstring!("com.epicgames.eglv2"))
                .join(obfstring!("device.json")),
        );
        files.push(
            l.join(obfstring!("FortniteGame"))
                .join(obfstring!("Saved"))
                .join(obfstring!("LMS"))
                .join(obfstring!("Manifest.sav")),
        );
    }
    if let Some(r) = &roaming {
        files.push(
            r.join(obfstring!("Epic"))
                .join(obfstring!("EpicOnlineServices"))
                .join(obfstring!("MainService"))
                .join(obfstring!("data.json")),
        );
    }
    if let Some(pf) = &pf86 {
        files.push(
            pf.join(obfstring!("Steam"))
                .join(obfstring!("steamapps"))
                .join(obfstring!("common"))
                .join(obfstring!("PUBG"))
                .join(obfstring!("TslGame"))
                .join(obfstring!("Binaries"))
                .join(obfstring!("Win64"))
                .join(obfstring!("cookies.dat")),
        );
    }
    files.push(PathBuf::from(obfstring!(
        r"C:\Program Files\EA\AC\eaanticheatdata0_1.dat"
    )));
    files.push(PathBuf::from(obfstring!(
        r"C:\System Volume Information\tracking.log"
    )));
    files.push(PathBuf::from(obfstring!(
        r"C:\System Volume Information\IndexerVolumeGuid"
    )));
    files.push(PathBuf::from(obfstring!(
        r"C:\System Volume Information\WPSettings.dat"
    )));
    files.push(PathBuf::from(obfstring!(
        r"C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\XboxLive\AuthStateCache.dat"
    )));

    for f in &files {
        n += clean_file(f, log);
    }

    // Diagnosis cache: wipe contents, keep the folder itself.
    if let Some(pd) = &programdata {
        let diag = pd.join(obfstring!("Microsoft")).join(obfstring!("Diagnosis"));
        n += clean_children(&diag, log);
    }

    n
}

fn clean_forensics(log: &dyn Fn(String)) -> usize {
    log(obfstring!(
        "[Forensics] Cleaning Prefetch, Recent, BAM, Diagnosis, EAC attestation & DNS..."
    ));
    let tokens = game_tokens();
    let mut n = 0usize;

    // Prefetch entries matching the game / anti-cheat tokens.
    if let Some(sysroot) = env_dir(&obfstring!("SystemRoot")) {
        let pf_dir = sysroot.join(obfstring!("Prefetch"));
        let mut removed = 0usize;
        if let Ok(rd) = fs::read_dir(&pf_dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let lower = name.to_lowercase();
                if lower.ends_with(".pf") && matches_game(&name, &tokens) {
                    if fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                        log(format!("{} {}", obfstring!("[CLEANED]"), e.path().display()));
                    }
                }
            }
        }
        if removed > 0 {
            log(format!(
                "{} {}",
                obfstring!("[CLEANED] Prefetch .pf files removed:"),
                removed
            ));
            n += removed;
        }
    }

    // Recent shortcuts matching the game / anti-cheat tokens.
    if let Some(roaming) = env_dir(&obfstring!("APPDATA")) {
        let recent = roaming
            .join(obfstring!("Microsoft"))
            .join(obfstring!("Windows"))
            .join(obfstring!("Recent"));
        let mut removed = 0usize;
        if let Ok(rd) = fs::read_dir(&recent) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.to_lowercase().ends_with(".lnk") && matches_game(&name, &tokens) {
                    if fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        if removed > 0 {
            log(format!("{} {}", obfstring!("[CLEANED] Recent entries removed:"), removed));
            n += removed;
        }
    }

    // BAM execution entries (per-user UserSettings subkeys).
    let bam_path = obfstring!(r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings");
    if let Ok(bam) = hklm().open_subkey(&bam_path) {
        let mut removed = 0usize;
        for sid in bam.enum_keys().filter_map(|k| k.ok()) {
            let Ok(key) = bam.open_subkey_with_flags(
                &sid,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
            ) else {
                continue;
            };
            let names: Vec<String> = key
                .enum_values()
                .filter_map(|v| v.ok())
                .map(|(name, _)| name)
                .collect();
            for name in names {
                if matches_game(&name, &tokens) && key.delete_value(&name).is_ok() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            log(format!("{} {}", obfstring!("[CLEANED] BAM execution entries removed:"), removed));
            n += removed;
        }
    }

    // EAC EOS attestation cache (recreated by the game on next launch).
    let att_path =
        obfstring!(r"SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation");
    if hklm().open_subkey(&att_path).is_ok() && hklm().delete_subkey_all(&att_path).is_ok() {
        log(obfstring!("[CLEANED] EAC EOS attestation key"));
        n += 1;
    }

    // DNS resolver cache.
    let dns_ok = Command::new(obfstr!("ipconfig"))
        .arg(obfstr!("/flushdns"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if dns_ok {
        log(obfstring!("[CLEANED] DNS cache flushed"));
        n += 1;
    }

    n
}

/// Runs the full user-mode trace cleaner. Returns the number of items removed.
pub fn clean_traces(log: &dyn Fn(String)) -> usize {
    let mut total = 0usize;
    total += clean_paths(log);
    total += clean_forensics(log);
    log(format!(
        "{} {}",
        obfstring!("[Cleaner] finished, items cleaned:"),
        total
    ));
    total
}
