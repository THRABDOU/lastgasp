# LastGasp desktop roadmap

**Proposed milestones through v1.0** · [Engineering handoff](../handoff.md) · [Linux validation checklist](release-roadmap.md)

A Windows or Linux user should be able to install LastGasp, choose what to record, close the window and receive an explanation when connectivity fails. Opening the notification should take them to the incident, evidence and suggested next step. The entire workflow should work without a terminal or a separate Go installation.

Keep the CLI and headless Linux service for administrators, servers and Raspberry Pi users. Share one Go recorder, configuration model, SQLite store and portable `.gasp` format. Keep recordings local. Require no account or mandatory telemetry. Explain which external probes run even with capture off.

## Milestones

These targets guide future development. Older phase documents retain their historical version labels. No release dates are assigned.

| Target | Deliverable | Completion criteria |
| --- | --- | --- |
| v0.1 | Linux baseline | Record results against the existing [release checks](release-roadmap.md). Document unresolved limits in any preview. Track open durability work in v0.2–0.3. |
| v0.2 | [Live Timeline](#live-timeline), [shared configuration, atomic updates and retention](#configuration-and-administration) implemented. | Verify service access, retention and low-space behavior on Linux hardware. |
| v0.3 | [Rolling disk capture and recovery](#packet-storage-and-recovery) implemented | Verify bounded rotation, incident protection, restart and power loss on hardware. |
| v0.4 | Portable service interfaces implemented | Verify Linux regressions and Windows capability reporting on hardware. |
| v0.5 | Wails desktop prototype implemented | Verify packaged windows on both platforms, authenticated service access, reconnect and independent window closure. |
| v0.6 | Guided settings and headless setup implemented | Verify first launch, permission denial, cancellation, rollback and headless equivalents. |
| v0.7 | Linux desktop packaging implemented | Test DEB and RPM installation, launcher, systemd startup, notifications, tray fallback, upgrade and removal on clean systems. |
| v0.8 | Windows service and IP Helper monitoring implemented | Verify service installation, interface changes, sleep, resume, diagnosis and replay on Windows hardware. |
| v0.9 | Windows installer and offline update verification implemented | Test signed EXE installation on clean x64 systems. Verify startup, signed updates, rollback and uninstall on both platforms. |
| Windows packet capture | Optional Npcap backend, service and desktop settings implemented | [Verify live Windows packets, recovery and exports](release-roadmap.md#windows-npcap-verification) before claiming parity. |
| v1.0 | Release preparation in progress | Pass the release checks below. Publish verified downloads, checksums, supported configurations and limitations. |

## Live Timeline

**Done on 2026-12-28.** The embedded dashboard follows live data automatically. Chromium tests passed with simulated outages and recoveries in all four ranges. A live 1h check on Windows used a local TCP endpoint. [Implementation and test results](../handoff.md#live-timeline-v02)

- The visible ladder updates all six tracks, incident markers and coverage gaps. **Refresh** requests an immediate update.
- Selecting an earlier moment holds the chart and preserves keyboard focus. **Resume live** catches up in the selected range.
- The header shows the last successful update and flags stale data. The dashboard retries after disconnects, catches up when the tab becomes visible and discards outdated responses.

**Linux release check still open.** Leave Timeline open during a controlled outage and recovery. Without clicking Refresh, verify the ladder shows both transitions as fresh data arrives. Repeat for 1h, 6h, 24h and 7d, accounting for bucket resolution. Check that historical inspection stays stable and returning to live catches up.

## First launch and everyday use

1. Explain service privileges, startup at boot, launcher and optional shortcut in the graphical installer. Start with health monitoring only.
2. Detect RAM, free disk and network interfaces. Recommend a profile, explain every setting, allow individual overrides and let users revise them later.
3. Choose **health only** (default), **diagnostic packet capture** (minimal) or **full packets**. Explain DNS visibility and sensitive payloads. Require explicit consent for capture and throughput sampling. Presets and upgrades must never silently enable capture.
4. Choose endpoints, optional TCP application checks, alert thresholds and quiet hours. Explain that an app target tests a host and port. Packet capture does not identify owning processes or decrypt HTTPS.
5. Preview combined disk use, free-space reserve, estimated history, daily writes and any required restart. Validate, apply and show the first successful sample. Explain pause and resume.
6. Notify once per outage with the affected layer and confidence. On recovery show duration and a replay action. Hide sensitive details on lock screens.

**Tray and window** — Show healthy, degraded, outage, recovering, paused and unavailable using text and icons. Include uptime, latency, recent incidents, dashboard, manual check, pause/resume, settings, help and quit. Closing the desktop leaves the service running. Provide equivalent window controls on desktops without a tray.

**ABYSSAL** — Keep Now, Timeline and Incident. Add an incident list, replay controls, statistics, storage, settings, lab and about/update views. Show buffer use, oldest packet, drops, write rate, disk reserve, evidence gaps and last successful write. Treat per-process application discovery and bandwidth accounting as separate future research.

## Resource profiles

These are starting values for benchmarks. Packet budgets apply only when capture is enabled. Allocate on demand. Measure total memory separately, including packet metadata, queues, SQLite and the desktop.

| Profile | Packet RAM ceiling | Rolling disk | Segment size | Aggregated history |
| --- | ---: | ---: | ---: | ---: |
| Lightweight | 32 MiB | 256 MiB | 8 MiB | 30 days |
| Balanced | 128 MiB | 2 GiB | 16 MiB | 90 days |
| Advanced | 256 MiB | 10 GiB | 64 MiB | 180 days |
| Custom | User choice | User choice | User choice | User choice |

Allow smaller budgets and RAM-only capture. Reject invalid units, overflow, segments larger than the disk budget and settings that exhaust the OS reserve. Warn about memory pressure and sustained writes.

### Balanced retention proposal

| Data | Starting policy |
| --- | --- |
| Raw probes | 48 hours |
| Aggregated statistics | 90 days |
| Incident diagnoses | 180 days |
| Rolling packet files | 2 GiB, oldest eligible file removed first |
| Saved incident packets | Separate 1 GiB quota with visible expiry and export controls |
| Operational logs | Rotate within 100 MiB |
| User exports | User-managed, excluded from cleanup |

The opt-in v0.2 policy uses a 1 GiB live-page threshold and 256 MiB free-space reserve by default. It reports physical database files including WAL and SHM separately. For rolling disk capture, include pending writes and temporary files in space estimates. If protected files fill the budget, pause new packet writes, warn the user and continue health checks. Never silently delete protected evidence or user exports.

### Storage planner

Divide usable rolling bytes by measured stored bytes per second to estimate history. Multiply that rate by 86,400 for daily writes. Let users enter a desired duration to estimate required space. Indicate uncertainty when idle or when traffic varies. At 10 Mbps of retained traffic, 2 GiB lasts about 29 minutes and writes total about 108 GB per day before overhead. Rotation limits disk occupancy while write volume can stay high.

## Packet storage and recovery

The [rolling disk writer](../internal/capture/disk.go) runs behind a bounded queue, rotates pcapng files and syncs dirty data every five seconds. It rebuilds an in-memory index from disk on restart. The [recovery reader](../internal/capture/recovery.go) keeps complete packet blocks from interrupted files. [Configuration](../README.md#enable-rolling-disk-capture)

The recorder waits for the post-recovery capture period, cancels pending freezes on a renewed outage and marks shortened follow-ups. Restart uses the last stored observation to estimate the beginning of downtime. Hardware validation remains open.

- Feed a bounded RAM queue into an independent disk writer. Test flushing every five seconds or earlier when a segment fills. Measure CPU, write volume, queue overflow and kernel drops.
- Rotate restricted-access pcapng files. Index timestamps, interface, profile and completeness. Define sync points for data and metadata. Measure the power-loss window separately from the flush interval.
- Protect the available lead-up at incident detection. Include new segments through recovery and a configurable follow-up period. Track shared files across overlapping incidents. Release protection after durable preservation or explicit expiration.
- On restart reconcile the index with disk, recover complete blocks, report truncated files and mark downtime unknown using the last durable observation.
- Test disk exhaustion, permission loss, slow storage, interrupted rotation, corrupt tails, process termination and power loss. Verify recovered files in Wireshark and replay exported bundles. Warn before sharing unredacted evidence.

## Configuration and administration

**Implemented.** The recorder reads `/etc/lastgasp/config.toml` on Linux and `%ProgramData%\LastGasp\config.toml` on Windows. Defaults, preset, saved overrides, `LASTGASP_DB` and explicit flags apply in increasing priority. `lastgasp config show` and `lastgasp config validate` use the same validation as `serve`. The current presets set packet RAM limits only. [Configuration examples](../README.md#save-and-check-recorder-settings)

**Implemented.** `config edit --from FILE` previews a complete replacement. `--apply` validates and saves the file atomically with a backup. `storage cleanup --dry-run` previews age limits for samples, events and minute rollups while protecting incident windows. [Preview and apply changes](../README.md#preview-and-apply-configuration-changes)

**Implemented.** `storage cleanup --apply` removes a single bounded batch. Automatic cleanup requires `enforce = true`. The recorder pauses history writes under pressure and keeps probing. [Retention and storage status](../README.md#limit-stored-history)

**Next.** Test the policy on constrained hardware. Define expiry for protected evidence before enabling any automatic evidence removal. Store desktop preferences per user.

Desktop settings show installed memory and free space on the database volume. The suggested profile is lightweight by default, balanced from 4 GiB RAM and 4 GiB free, and advanced from 16 GiB RAM and 20 GiB free. The operator chooses the profile and separately authorizes capture.

CLI equivalents for the graphical controls

```text
lastgasp setup
lastgasp config preset balanced
lastgasp storage estimate --bytes-per-second 1250000
```

Use shared validation for interactive and unattended deployments. Require administrator authorization for machine-wide changes.

## Platform design

The recorder reports host capabilities in status. Use `lastgasp serve --control` for desktop discovery. Linux checks the peer UID on a private Unix socket. Windows limits the named pipe to the recorder account, SYSTEM, administrators and the designated service operator. The dashboard still requires its token. Windows uses IP Helper polling. The capture status reports actual packet source availability and errors.

Evaluate Wails first. Verify WebView dependencies, packaged size, memory, keyboard accessibility and reduced motion on both platforms before committing to the framework. Run the desktop as the signed-in user. Keep required network privileges in the background service.

| Area | Linux | Windows |
| --- | --- | --- |
| Service and events | systemd, netlink, existing watchers | Windows Service, IP Helper, WLAN and power events |
| Local control | Unix socket with peer identity and permissions | Named pipe with access controls and client identity |
| Capture | Existing AF_PACKET backend | Separately installed Npcap for Ethernet-format adapters. No driver redistribution. |
| Distribution | AMD64 DEB and RPM, test ARM64 separately | x64 installer first, ARM64 after validation |

Keep browser access read-only. Put privileged actions behind a versioned local interface with authentication and per-operation authorization. Test separate users, pre-login startup, desktop reconnection and access denial. Preserve settings and history on upgrade. Offer explicit data retention choices on removal.

## Release checks

The [v0.9 CI run](https://github.com/THRABDOU/lastgasp/actions/runs/52340303650) passed the Linux lab, race tests, short soak, fuzzing, both desktop builds, Linux packaging and unsigned Windows installation, upgrade and removal. The hardware, signing and independent usability checks below remain open.

- Run the [hardware and evidence checklist](release-roadmap.md) on Linux laptop and Pi, plus a Windows laptop soak. Test cable removal, Wi-Fi changes, DNS failure, sleep, reboot and low disk. Measure overhead by profile and capture mode. Keep the existing Linux memory threshold as a baseline for that build.
- Verify fresh install, upgrades, rollback, uninstall and offline replay for each advertised platform. Document minimum OS versions, runtime dependencies and unsupported capabilities.
- Validate bundle compatibility, IPv6 and DHCPv6 redaction, privacy defaults, authorization, package signatures, checksums and license notices.
- Ask at least ten independent testers to install, diagnose and export without assistance. Include keyboard-only use, reduced motion, scaling and tray-less desktops. Record failures, fixes and retest results.
