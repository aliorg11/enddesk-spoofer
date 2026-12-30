# ROB RUN Spoofer

Windows GUI spoofer for the ROB RUN (Kefir, Easy Anti-Cheat EOS) HWID ban.
Rust + egui, single exe, admin required.

## What it changes (user-mode surface)

| Layer | Mechanism |
| --- | --- |
| MAC addresses | `NetworkAddress` under the adapter's network class subkey, then adapter restart via `netsh` |
| MachineGuid | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| ProductId | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId` |
| InstallDate | `...\CurrentVersion\InstallDate` (Unix seconds, 1 day - ~3 years back) |
| RegisteredOwner / Organization | `...\CurrentVersion\RegisteredOwner` / `RegisteredOrganization` |
| ComputerName (opt-in) | `SetComputerNameExW`, applies on reboot |

Optional: checkbox `rename PC` gives the machine a fresh `ROB-xxxx` name.

## NOT covered

Firmware-burned IDs are unreachable from user mode and need a kernel driver:
SMBIOS UUID / serials, disk serial, CPUID, GPU identifiers.

## Usage

1. Download `robrun-spoofer-windows-x64.zip` from Releases (or the build artifact).
2. Run `robrun-spoofer.exe` — accept the UAC prompt (the app relaunches itself elevated).
3. Click **SPOOF EVERYTHING** (optionally tick `rename PC` first).
4. Reboot. EAC reads these identifiers at boot.

Backup: first spoof writes `hwid_backup.json` next to the exe with the identifiers
as they were *before* the spoof. It is kept (never overwritten by later spoofs).
If an older backup from the PowerShell tool exists (`robrun-unban/hwid_backup.json`
next to the exe, one/two levels up, or in the working directory), it is imported
automatically instead.

**Restore backup** puts every recorded value back, restarts adapters, and consumes
the backup file. Reboot after restoring.

## CLI modes

```
robrun-spoofer.exe --scan                # print current fingerprint as JSON
robrun-spoofer.exe --spoof [--rename]    # spoof headless
robrun-spoofer.exe --restore             # restore from backup
```

Release builds are GUI-subsystem (`windows`), so CLI output needs a console-attached
shell or a debug build (`cargo run -- --scan`).

## Build

```
cargo build --release
```

Output: `target/release/robrun-spoofer.exe`.

GitHub Actions builds on every push to `main` (artifact: `robrun-spoofer-windows-x64`).
Pushing a `v*` tag also publishes a GitHub Release with the zip attached.

## Layout

| File | Role |
| --- | --- |
| `src/main.rs` | entry point, UAC self-elevation, CLI modes |
| `src/core.rs` | registry + WMI adapter enumeration, backup/spoof/restore |
| `src/app.rs` | egui GUI, worker thread + log channel |
| `.github/workflows/build.yml` | CI: build, zip, artifact, release on tag |
