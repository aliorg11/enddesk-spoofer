// report.rs -- self-contained HTML before/after report for EndDesk Spoofer 1.2.
// Renders the pre-spoof baseline (hwid_backup.json if present) against the live
// snapshot and shows a spoof score, mirroring the Melfuzz checker flow without
// any external assets or server.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use obfstr::obfstring;

use crate::core::{self, Snapshot};

fn edid_serial_hex(b: &[u8]) -> String {
    if b.len() >= 16 {
        format!(
            "{:08X}",
            u32::from_le_bytes([b[12], b[13], b[14], b[15]])
        )
    } else {
        String::new()
    }
}

fn fields(s: &Snapshot) -> Vec<(String, String)> {
    let mut out = vec![
        (obfstring!("MachineGuid"), s.machine_guid.clone()),
        (obfstring!("ProductId"), s.product_id.clone()),
        (obfstring!("InstallDate"), s.install_date.to_string()),
        (
            obfstring!("RegisteredOwner"),
            s.registered_owner.clone(),
        ),
        (
            obfstring!("RegisteredOrganization"),
            s.registered_organization.clone(),
        ),
        (obfstring!("ComputerName"), s.computer_name.clone()),
        (
            obfstring!("SQMClient MachineId"),
            s.sqm_machine_id.clone(),
        ),
        (
            obfstring!("HwProfileGuid"),
            s.hw_profile_guid.clone(),
        ),
        (obfstring!("SusClientId"), s.sus_client_id.clone()),
    ];

    for a in &s.adapters {
        out.push((
            format!("{} {}", obfstring!("MAC"), a.name),
            a.mac_address.clone(),
        ));
    }
    for m in &s.monitors {
        out.push((
            format!(
                "{} {}\\{}",
                obfstring!("EDID"),
                m.hardware_id,
                m.instance_id
            ),
            edid_serial_hex(&m.edid),
        ));
    }
    for v in &s.volumes {
        out.push((
            format!("{} {}", obfstring!("Volume"), v.drive),
            v.serial.clone(),
        ));
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

const CSS: &str = r#"
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0e1116;color:#e6edf3;margin:0;padding:24px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:#8b949e;font-size:13px;margin-bottom:18px}
.score{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 16px;margin-bottom:18px}
.bar{height:10px;background:#21262d;border-radius:5px;overflow:hidden;margin-top:8px}
.fill{height:100%;background:linear-gradient(90deg,#2ea043,#39c5bb)}
table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:10px;overflow:hidden;font-size:13px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top;word-break:break-all}
th{background:#1f2630;color:#c9d1d9;font-weight:600}
tr:last-child td{border-bottom:none}
.same{color:#8b949e}
.changed{color:#3fb950;font-weight:600}
.none{color:#6e7681}
"#;

pub fn export_report(log: &dyn Fn(String)) -> Result<PathBuf, String> {
    let cur = core::scan(log);
    let baseline = core::find_existing_backup()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|d| core::snapshot_from_json(&d).ok());

    let cur_fields = fields(&cur);
    let base_map: Option<HashMap<String, String>> = baseline.as_ref().map(|b| {
        fields(b)
            .into_iter()
            .collect::<HashMap<String, String>>()
    });

    let total = cur_fields.len();
    let mut changed = 0usize;
    let mut rows = String::new();

    for (label, after) in &cur_fields {
        let before = base_map
            .as_ref()
            .and_then(|m| m.get(label))
            .cloned();
        let status = match (&before, &base_map) {
            (Some(b), _) if b == after => {
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"same\">same</td></tr>",
                    esc(label),
                    esc(b),
                    esc(after)
                ));
                "same"
            }
            (Some(b), _) => {
                changed += 1;
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"changed\">changed</td></tr>",
                    esc(label),
                    esc(b),
                    esc(after)
                ));
                "changed"
            }
            (None, _) => {
                rows.push_str(&format!(
                    "<tr><td>{}</td><td class=\"none\">n/a</td><td>{}</td><td class=\"none\">no baseline</td></tr>",
                    esc(label),
                    esc(after)
                ));
                "none"
            }
        };
        let _ = status;
    }

    let pct = if base_map.is_some() && total > 0 {
        (changed * 100) / total
    } else {
        0
    };
    let summary = if base_map.is_some() {
        format!(
            "{} {} {} {} ({}%)",
            obfstring!("Spoof Score:"),
            changed,
            obfstring!("of"),
            total,
            pct
        )
    } else {
        obfstring!("No baseline backup found -- run a spoof first to enable comparison.")
    };

    let mut html = String::new();
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str("<title>");
    html.push_str(&obfstring!("EndDesk Spoofer Report"));
    html.push_str("</title><style>");
    html.push_str(CSS);
    html.push_str("</style></head><body><h1>");
    html.push_str(&obfstring!("EndDesk Spoofer Report"));
    html.push_str("</h1><div class=\"sub\">");
    html.push_str(&esc(&cur.timestamp));
    html.push_str(" &middot; ");
    html.push_str(&esc(&cur.computer_name));
    html.push_str("</div><div class=\"score\">");
    html.push_str(&esc(&summary));
    html.push_str("<div class=\"bar\"><div class=\"fill\" style=\"width:");
    html.push_str(&format!("{}", pct));
    html.push_str("%\"></div></div></div><table><tr><th>");
    html.push_str(&obfstring!("Field"));
    html.push_str("</th><th>");
    html.push_str(&obfstring!("Before"));
    html.push_str("</th><th>");
    html.push_str(&obfstring!("After"));
    html.push_str("</th><th>");
    html.push_str(&obfstring!("Status"));
    html.push_str("</th></tr>");
    html.push_str(&rows);
    html.push_str("</table><div class=\"sub\" style=\"margin-top:14px\">");
    html.push_str(&obfstring!("Telegram:"));
    html.push(' ');
    html.push_str(&crate::core::telegram_handle());
    html.push_str("</div></body></html>");

    let path = core::app_dir().join(obfstring!("enddesk_report.html"));
    fs::write(&path, html)
        .map_err(|e| format!("{} {}: {}", obfstring!("write report"), path.display(), e))?;
    log(format!(
        "{} {}",
        obfstring!("[LOG] Saved report ->"),
        path.display()
    ));
    Ok(path)
}
