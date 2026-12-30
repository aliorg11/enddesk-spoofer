// app.rs -- egui GUI for EndDesk Spoofer 1.2.
// All heavy work (WMI, registry writes, adapter restarts, EDID/volume/cleaner)
// runs on a worker thread so the window stays responsive; the worker streams log
// lines back over a channel. UI strings are obfuscated so a static pass over the
// binary reveals no labels.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui::{self, Color32, RichText};
use obfstr::obfstring;

use crate::core::{self, Options, Snapshot};

enum Job {
    Scan,
    Spoof,
    Restore,
    Clean,
    Report,
}

enum Msg {
    Log(String),
    State(Snapshot),
    Done { ok: bool, status: String },
}

struct Emit {
    tx: Sender<Msg>,
    ctx: egui::Context,
}

impl Emit {
    fn log(&self, s: String) {
        let _ = self.tx.send(Msg::Log(s));
        self.ctx.request_repaint();
    }
    fn state(&self, s: Snapshot) {
        let _ = self.tx.send(Msg::State(s));
        self.ctx.request_repaint();
    }
    fn done(&self, ok: bool, status: String) {
        let _ = self.tx.send(Msg::Done { ok, status });
        self.ctx.request_repaint();
    }
}

pub struct SpooferApp {
    admin: bool,
    state: Option<Snapshot>,
    log: Vec<String>,
    busy: bool,
    rename_pc: bool,
    opt_edid: bool,
    opt_volume: bool,
    opt_regids: bool,
    opt_clean: bool,
    rx: Option<Receiver<Msg>>,
    status: String,
    status_ok: bool,
    backup_present: bool,
}

impl SpooferApp {
    pub fn new(cc: &eframe::CreationContext<'_>, admin: bool) -> Self {
        let mut app = Self {
            admin,
            state: None,
            log: Vec::new(),
            busy: false,
            rename_pc: false,
            opt_edid: true,
            opt_volume: true,
            opt_regids: true,
            opt_clean: true,
            rx: None,
            status: String::new(),
            status_ok: true,
            backup_present: core::find_existing_backup().is_some(),
        };
        app.start_job(cc.egui_ctx.clone(), Job::Scan);
        app
    }

    fn start_job(&mut self, ctx: egui::Context, job: Job) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status_ok = true;
        self.status = match job {
            Job::Scan => obfstring!("scanning..."),
            Job::Spoof => obfstring!("spoofing..."),
            Job::Restore => obfstring!("restoring..."),
            Job::Clean => obfstring!("cleaning..."),
            Job::Report => obfstring!("building report..."),
        };
        let (tx, rx) = mpsc::channel::<Msg>();
        self.rx = Some(rx);
        let opts = Options {
            rename_pc: self.rename_pc,
            edid: self.opt_edid,
            volume: self.opt_volume,
            registry_ids: self.opt_regids,
            clean: self.opt_clean,
            open_tg: true,
        };

        thread::spawn(move || {
            let emit = Emit { tx, ctx };
            let logf = |s: String| emit.log(s);
            let result: Result<String, String> = match job {
                Job::Scan => {
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    Ok(obfstring!("scan complete"))
                }
                Job::Spoof => {
                    let r = core::spoof(&logf, &opts);
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    r.map(|_| obfstring!("spoof applied -- reboot now"))
                }
                Job::Restore => {
                    let r = core::restore(&logf);
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    r.map(|_| obfstring!("restore complete -- reboot to apply"))
                }
                Job::Clean => {
                    let n = crate::clean::clean_traces(&logf);
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    Ok(format!("{} {}", obfstring!("traces cleaned:"), n))
                }
                Job::Report => crate::report::export_report(&logf).map(|p| {
                    format!("{} {}", obfstring!("report saved:"), p.display())
                }),
            };
            match result {
                Ok(s) => emit.done(true, s),
                Err(e) => emit.done(false, e),
            }
        });
    }

    fn poll(&mut self) {
        let mut msgs = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
        }
        for m in msgs {
            match m {
                Msg::Log(s) => {
                    self.log.push(s);
                    if self.log.len() > 400 {
                        self.log.remove(0);
                    }
                }
                Msg::State(s) => {
                    self.state = Some(s);
                    self.backup_present = core::find_existing_backup().is_some();
                }
                Msg::Done { ok, status } => {
                    self.busy = false;
                    self.rx = None;
                    self.status_ok = ok;
                    self.status = status;
                    self.backup_present = core::find_existing_backup().is_some();
                }
            }
        }
    }
}

impl eframe::App for SpooferApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        let ctx = ui.ctx().clone();

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(RichText::new(obfstring!("EndDesk Spoofer")).strong());
                ui.label(
                    RichText::new(obfstring!("v1.2.1  |  hardware fingerprint spoofer")).weak(),
                );
                ui.separator();
                ui.label(RichText::new(core::telegram_handle()).monospace());
                if ui.button(obfstring!("Open Telegram")).clicked() {
                    core::open_telegram();
                }
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if self.admin {
                    ui.colored_label(Color32::from_rgb(80, 200, 120), obfstring!("ADMIN"));
                } else {
                    ui.colored_label(Color32::from_rgb(235, 95, 95), obfstring!("NOT ADMIN"));
                }
                ui.separator();
                let pc = self
                    .state
                    .as_ref()
                    .map(|s| s.computer_name.as_str())
                    .unwrap_or("");
                ui.label(format!("{} {}", obfstring!("Computer:"), pc));
                ui.separator();
                if self.backup_present {
                    ui.label(obfstring!("Backup: present"));
                } else {
                    ui.label(obfstring!("Backup: none (auto-created on first spoof)"));
                }
            });

            if !self.admin {
                ui.add_space(4.0);
                ui.colored_label(
                    Color32::from_rgb(235, 95, 95),
                    obfstring!(
                        "Not elevated. Relaunch and accept the UAC prompt to enable spoofing."
                    ),
                );
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let can_act = self.admin && !self.busy;
                if ui
                    .add_enabled(
                        can_act,
                        egui::Button::new(RichText::new(obfstring!("SPOOF EVERYTHING")).strong()),
                    )
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Spoof);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new(obfstring!("Refresh")))
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Scan);
                }
                if ui
                    .add_enabled(
                        can_act && self.backup_present,
                        egui::Button::new(obfstring!("Restore backup")),
                    )
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Restore);
                }
                if ui
                    .add_enabled(can_act, egui::Button::new(obfstring!("Clean traces")))
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Clean);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new(obfstring!("Export report")))
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Report);
                }
                if self.busy {
                    ui.spinner();
                }
                if !self.status.is_empty() {
                    let color = if self.status_ok {
                        Color32::from_rgb(120, 200, 255)
                    } else {
                        Color32::from_rgb(235, 95, 95)
                    };
                    ui.colored_label(color, &self.status);
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.rename_pc, obfstring!("rename PC (DESK-xxxx)"));
                ui.checkbox(&mut self.opt_edid, obfstring!("EDID"));
                ui.checkbox(&mut self.opt_volume, obfstring!("volume serial"));
                ui.checkbox(&mut self.opt_regids, obfstring!("SQM / HwProfile / WU IDs"));
                ui.checkbox(&mut self.opt_clean, obfstring!("clean traces"));
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            if let Some(s) = &self.state {
                ui.strong(RichText::new(obfstring!("System identifiers")));
                ui.add_space(2.0);
                egui::Grid::new("ids_grid")
                    .num_columns(2)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(obfstring!("MachineGuid"));
                        ui.monospace(&s.machine_guid);
                        ui.end_row();
                        ui.label(obfstring!("ProductId"));
                        ui.monospace(&s.product_id);
                        ui.end_row();
                        ui.label(obfstring!("InstallDate"));
                        ui.monospace(format!("{}", s.install_date));
                        ui.end_row();
                        ui.label(obfstring!("RegisteredOwner"));
                        ui.monospace(&s.registered_owner);
                        ui.end_row();
                        ui.label(obfstring!("RegisteredOrganization"));
                        ui.monospace(&s.registered_organization);
                        ui.end_row();
                        ui.label(obfstring!("SQMClient"));
                        ui.monospace(&s.sqm_machine_id);
                        ui.end_row();
                        ui.label(obfstring!("HwProfileGuid"));
                        ui.monospace(&s.hw_profile_guid);
                        ui.end_row();
                        ui.label(obfstring!("SusClientId"));
                        ui.monospace(&s.sus_client_id);
                        ui.end_row();
                    });

                ui.add_space(10.0);
                ui.strong(RichText::new(obfstring!("Network adapters")));
                ui.add_space(2.0);
                egui::Grid::new("adapters_grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong(RichText::new(obfstring!("Adapter")));
                        ui.strong(RichText::new(obfstring!("Description")));
                        ui.strong(RichText::new(obfstring!("MAC")));
                        ui.end_row();
                        for a in &s.adapters {
                            ui.label(&a.name);
                            ui.label(&a.interface_description);
                            if a.mac_address.is_empty() {
                                ui.weak(RichText::new(obfstring!("n/a")));
                            } else {
                                ui.monospace(&a.mac_address);
                            }
                            ui.end_row();
                        }
                    });

                if !s.monitors.is_empty() {
                    ui.add_space(10.0);
                    ui.strong(RichText::new(obfstring!("Monitors (EDID)")));
                    ui.add_space(2.0);
                    egui::Grid::new("monitors_grid")
                        .num_columns(2)
                        .striped(true)
                        .spacing([18.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong(RichText::new(obfstring!("Monitor")));
                            ui.strong(RichText::new(obfstring!("EDID serial")));
                            ui.end_row();
                            for m in &s.monitors {
                                ui.label(format!(
                                    "{}\\{}",
                                    m.hardware_id, m.instance_id
                                ));
                                ui.monospace(format!("{:08X}", core::edid_serial(&m.edid)));
                                ui.end_row();
                            }
                        });
                }

                if !s.volumes.is_empty() {
                    ui.add_space(10.0);
                    ui.strong(RichText::new(obfstring!("Volumes")));
                    ui.add_space(2.0);
                    egui::Grid::new("volumes_grid")
                        .num_columns(2)
                        .striped(true)
                        .spacing([18.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong(RichText::new(obfstring!("Drive")));
                            ui.strong(RichText::new(obfstring!("Serial")));
                            ui.end_row();
                            for v in &s.volumes {
                                ui.label(&v.drive);
                                ui.monospace(&v.serial);
                                ui.end_row();
                            }
                        });
                }
            } else {
                ui.weak(RichText::new(obfstring!("scanning...")));
            }

            ui.add_space(10.0);
            ui.separator();
            ui.horizontal(|ui| {
                ui.strong(RichText::new(obfstring!("Log")));
                if !self.log.is_empty() && ui.button(obfstring!("clear")).clicked() {
                    self.log.clear();
                }
            });
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .max_height(170.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for line in &self.log {
                        ui.monospace(line);
                    }
                });

            ui.add_space(4.0);
            ui.weak(RichText::new(obfstring!(
                "User-mode surface: MACs, EDID, volume serials, MachineGuid/ProductId/InstallDate/Owner, SQM/HwProfile/WU IDs, ComputerName, trace cleanup. Firmware IDs (SMBIOS UUID/serials, disk serial, CPUID, GPU, TPM) need a kernel driver and are not covered."
            )));
            ui.horizontal(|ui| {
                ui.weak(RichText::new(obfstring!("Telegram:")));
                if ui
                    .link(RichText::new(core::telegram_handle()).monospace())
                    .clicked()
                {
                    core::open_telegram();
                }
            });
        });
    }
}
