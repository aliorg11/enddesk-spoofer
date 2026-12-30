// app.rs -- egui GUI for the ROB RUN spoofer.
// All heavy work (WMI, registry writes, adapter restarts) runs on a worker thread
// so the window stays responsive; the worker streams log lines back over a channel.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui::{self, Color32, RichText};

use crate::core::{self, Snapshot};

enum Job {
    Scan,
    Spoof,
    Restore,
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
            Job::Scan => "scanning...".to_string(),
            Job::Spoof => "spoofing...".to_string(),
            Job::Restore => "restoring...".to_string(),
        };
        let (tx, rx) = mpsc::channel::<Msg>();
        self.rx = Some(rx);
        let rename_pc = self.rename_pc;

        thread::spawn(move || {
            let emit = Emit { tx, ctx };
            let logf = |s: String| emit.log(s);
            let result: Result<&str, String> = match job {
                Job::Scan => {
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    Ok("scan complete")
                }
                Job::Spoof => {
                    let r = core::spoof(&logf, rename_pc);
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    r.map(|_| "spoof applied -- reboot now")
                }
                Job::Restore => {
                    let r = core::restore(&logf);
                    let snap = core::scan(&logf);
                    emit.state(snap);
                    r.map(|_| "restore complete -- reboot to apply")
                }
            };
            match result {
                Ok(s) => emit.done(true, s.to_string()),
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
                ui.heading("ROB RUN SPOOFER");
                ui.label(RichText::new("v1.0  |  EAC (EOS) hardware fingerprint spoofer").weak());
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if self.admin {
                    ui.colored_label(Color32::from_rgb(80, 200, 120), "ADMIN");
                } else {
                    ui.colored_label(Color32::from_rgb(235, 95, 95), "NOT ADMIN");
                }
                ui.separator();
                let pc = self
                    .state
                    .as_ref()
                    .map(|s| s.computer_name.as_str())
                    .unwrap_or("");
                ui.label(format!("Computer: {}", pc));
                ui.separator();
                if self.backup_present {
                    ui.label("Backup: present");
                } else {
                    ui.label("Backup: none (auto-created on first spoof)");
                }
            });

            if !self.admin {
                ui.add_space(4.0);
                ui.colored_label(
                    Color32::from_rgb(235, 95, 95),
                    "Not elevated. Relaunch and accept the UAC prompt to enable spoofing.",
                );
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let can_act = self.admin && !self.busy;
                if ui
                    .add_enabled(
                        can_act,
                        egui::Button::new(RichText::new("SPOOF EVERYTHING").strong()),
                    )
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Spoof);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Refresh"))
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Scan);
                }
                if ui
                    .add_enabled(can_act && self.backup_present, egui::Button::new("Restore backup"))
                    .clicked()
                {
                    self.start_job(ctx.clone(), Job::Restore);
                }
                ui.checkbox(&mut self.rename_pc, "rename PC (ROB-xxxx)");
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

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            if let Some(s) = &self.state {
                ui.strong("System identifiers");
                ui.add_space(2.0);
                egui::Grid::new("ids_grid")
                    .num_columns(2)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("MachineGuid");
                        ui.monospace(&s.machine_guid);
                        ui.end_row();
                        ui.label("ProductId");
                        ui.monospace(&s.product_id);
                        ui.end_row();
                        ui.label("InstallDate");
                        ui.monospace(format!("{}", s.install_date));
                        ui.end_row();
                        ui.label("RegisteredOwner");
                        ui.monospace(&s.registered_owner);
                        ui.end_row();
                        ui.label("RegisteredOrganization");
                        ui.monospace(&s.registered_organization);
                        ui.end_row();
                    });

                ui.add_space(10.0);
                ui.strong("Network adapters");
                ui.add_space(2.0);
                egui::Grid::new("adapters_grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Adapter");
                        ui.strong("Description");
                        ui.strong("MAC");
                        ui.end_row();
                        for a in &s.adapters {
                            ui.label(&a.name);
                            ui.label(&a.interface_description);
                            if a.mac_address.is_empty() {
                                ui.weak("n/a");
                            } else {
                                ui.monospace(&a.mac_address);
                            }
                            ui.end_row();
                        }
                    });
            } else {
                ui.weak("scanning...");
            }

            ui.add_space(10.0);
            ui.separator();
            ui.horizontal(|ui| {
                ui.strong("Log");
                if !self.log.is_empty() && ui.button("clear").clicked() {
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
            ui.weak(
                "User-mode surface: physical adapter MACs + registry identifiers. Firmware IDs \
                 (SMBIOS UUID/serials, disk serial, CPUID, GPU) need a kernel driver and are not covered.",
            );
        });
    }
}
