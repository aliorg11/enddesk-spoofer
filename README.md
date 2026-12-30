# EndDesk Spoofer

Windows GUI hardware fingerprint spoofer for the ROB RUN (Kefir, Easy Anti-Cheat EOS) HWID ban.
Rust + egui, single exe, admin required. Rebranded from the earlier `robrun-spoofer` build.

## What it changes (user-mode surface)

| Layer | Mechanism |
| --- | --- |
| MAC addresses | `NetworkAddress` under the adapter's network class subkey, then adapter restart via `netsh` |
| MachineGuid | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| ProductId | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId` |
| InstallDate | `...\CurrentVersion\InstallDate` (Unix seconds, 1 day - ~3 years back) |
| RegisteredOwner / Organization | `...\CurrentVersion\RegisteredOwner` / `RegisteredOrganization` |
| ComputerName (opt-in) | `SetComputerNameExW`, applies on reboot |

#### v1.2 additions (ported from Melfuzz Spoofer user-mode layer)

| Layer | Mechanism |
| --- | --- |
| Monitor EDID serial | random u32 into EDID bytes 12..16 (LE) + base-block checksum at byte 127; written to both `EDID` and `EDID_OVERRIDE` under `Enum\DISPLAY\<hw>\<inst>\Device Parameters` (applies on reboot) |
| Volume serial | `VolumeId64.exe -nobanner <drive> XXXX-XXXX` per fixed NTFS drive (Sysinternals, auto-downloaded via `curl.exe` + `tar.exe` if missing) (applies on reboot) |
| SQMClient MachineId | `HKLM\SOFTWARE\Microsoft\SQMClient\MachineId` braced GUID |
| HwProfileGuid | `HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001\HwProfileGuid` braced GUID |
| SusClientId | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\SusClientId` plain uppercase GUID (`SusClientIdValidation` left untouched) |
| Connectivity gate | after MAC layer: TCP probe to 1.1.1.1:53 / 8.8.8.8:53 / 1.1.1.1:443; on failure every MAC change is rolled back to its prior `NetworkAddress` (or deleted) |
| Trace cleaner | Kefir / ROB RUN / EAC / EOS / Steam / Epic / Unity dirs, Prefetch + Recent + BAM entries matching game tokens, Diagnosis cache, EAC EOS `Attestation` key, `tracking.log`, `ipconfig /flushdns` |
| HTML report | `enddesk_report.html` next to the exe — baseline from `hwid_backup.json` vs current scan, per-field changed/same status and spoof score |

**Telegram** — the operator channel `@EndDesk` is shown in the app header and footer
(`Open Telegram` button opens `https://t.me/EndDesk` in the Telegram app / browser), and
every spoof opens the same link automatically when it finishes (log line
`Telegram opened: @EndDesk`; disable with `--no-telegram` in CLI mode).

`SPOOF EVERYTHING` runs every layer above; each layer has its own checkbox (renaming PC stays opt-in).
All new backup fields (`SQMClientMachineId`, `HwProfileGuid`, `SusClientId`, `Monitors`,
`Volumes`) are persisted in `hwid_backup.json`; a legacy v1.1 backup is auto-extended with
the current values for the new fields before the first v1.2 spoof, and `Restore backup`
puts EDID bytes back, deletes `EDID_OVERRIDE` if it did not exist before, and rewrites the
recorded volume serials.

Optional: checkbox `rename PC` gives the machine a fresh `DESK-xxxx` name.

## NOT covered

Firmware-burned IDs are unreachable from user mode and need a kernel driver:
SMBIOS UUID / serials, disk hardware serial, CPUID, GPU identifiers, GPT disk GUID,
permanent (NDIS) MAC. The Melfuzz kernel/UEFI layers (`AsUpIO`/`RTCore64` mapper,
`melfuzz_kernel.sys`, `spoofer.efi`/`HvDxe.efi`) are not part of this build.

## Hardening (v1.2)

- **String obfuscation** — `obfstr` compile-time encryption for every mechanism string:
  registry paths, value names, WMI query, `netsh` arguments, backup JSON keys, UI strings
  and guard strings. The release exe carries no plaintext identifier names.
- **No serde key leakage** — WMI row and backup JSON are (de)serialized by hand with
  runtime-obfuscated keys, so `serde_derive` does not stamp field names into the binary.
- **Binary hygiene** — release profile: `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`,
  `debug = false`, `panic = "abort"`; CI adds `--remap-path-prefix` so build paths do not leak.
  CI fails the build if any watched plaintext mechanism string appears in the exe.
- **Runtime anti-analysis guard (release builds only)** — `IsDebuggerPresent`,
  `CheckRemoteDebuggerPresent`, PEB `BeingDebugged` + `NtGlobalFlag`,
  `NtQueryInformationProcess` (`DebugPort` / `DebugObjectHandle` / `DebugFlags`, resolved
  dynamically from ntdll), a timing probe, and a process scan against compile-time hashes
  of reversing/debugging tool names (`x64dbg`, `IDA`, `WinDbg`, `Ghidra`, `dnSpy`,
  `Process Hacker` / `System Informer`, `Cheat Engine`, `PEStudio`, `DIE`, `HxD`, ...).
  Any hit exits silently. Checked at startup and every ~1.8 s. Debug builds skip the guard
  so `cargo run` stays testable.
- **Honest ceiling** — obfuscation plus anti-debug raises the reversing cost; it is not a
  cryptographic guarantee. A determined analyst can still dump decrypted strings from the
  stack at runtime.

## Usage

1. Download `enddesk-spoofer-windows-x64.zip` from Releases (or the build artifact).
2. Close debuggers / reversing tools first (the release guard exits if one is running).
3. Run `enddesk-spoofer.exe` — accept the UAC prompt (the app relaunches itself elevated).
4. Click **SPOOF EVERYTHING** (optionally tick `rename PC` first).
5. Reboot. EAC reads these identifiers at boot.

Backup: first spoof writes `hwid_backup.json` next to the exe with the identifiers
as they were *before* the spoof. It is kept (never overwritten by later spoofs).
If an older backup from the PowerShell tool exists (`robrun-unban/hwid_backup.json`
next to the exe, one/two levels up, or in the working directory), it is imported
automatically instead.

**Restore backup** puts every recorded value back, restarts adapters, and consumes
the backup file. Reboot after restoring.

## CLI modes

```
enddesk-spoofer.exe --scan                                # print current fingerprint as JSON
enddesk-spoofer.exe --spoof [--rename] [--no-edid] [--no-volume] [--no-regids] [--no-clean]
enddesk-spoofer.exe --restore                             # restore from backup
enddesk-spoofer.exe --clean                               # trace cleaner only
enddesk-spoofer.exe --report                              # write enddesk_report.html
enddesk-spoofer.exe --telegram                            # open https://t.me/EndDesk
```

Release builds are GUI-subsystem (`windows`), so CLI output needs a console-attached
shell or a debug build (`cargo run -- --scan`). The anti-analysis guard applies to
release builds in CLI mode too.

## Build

```
cargo build --release
```

Output: `target/release/enddesk-spoofer.exe`.

GitHub Actions builds on every push to `main` (artifact: `enddesk-spoofer-windows-x64`).
Pushing a `v*` tag also publishes a GitHub Release with the zip attached.

## Layout

| File | Role |
| --- | --- |
| `src/main.rs` | entry point, UAC self-elevation, CLI modes |
| `src/core.rs` | registry + WMI adapter enumeration, EDID, volume serial, spoof/restore |
| `src/clean.rs` | game / anti-cheat trace cleaner |
| `src/report.rs` | HTML before/after report exporter |
| `src/app.rs` | egui GUI, worker thread + log channel |
| `src/guard.rs` | release-only anti-debug / anti-tool guard |
| `.cargo/config.toml` | `OBFSTR_SEED` (per-build string obfuscation seed) |
| `.github/workflows/build.yml` | CI: build, obfuscation check, zip, artifact, release on tag |
