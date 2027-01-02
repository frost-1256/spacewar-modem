# spacewar-modem

Clean-room, open-source Windows 11 ARM64 cellular modem, IPA, MBBCx, SMS, and VoLTE/IMS bring-up stack for the Nothing Phone (1) (`spacewar`, Qualcomm SM7325 / Snapdragon 778G+ / integrated X53 5G Modem-RF).

## Dual-Boot EFS Safety Guarantee

Nothing Phone (1) dual-boots Android (LineageOS 24.0) and Windows 11 ARM64 (22H2 & 26H2 `26300.10253`).
**`spacewar-modem` NEVER opens or writes to raw UFS LUN 5 (`modemst1`/`modemst2`/`fsg`/`fsc`)** — verified live with **0 writes to UFS LUN 1–5** alongside `EpiUfsGuard` (`spacewar-ufs-guard`).

`epirmtfs.exe` serves QMI `RMTFS (0x0E)` strictly Copy-on-Write against local files under `%ProgramData%\EpiModem\efs\` (legacy fallback: `%ProgramData%\spacewar-modem\efs\`):
- `golden\modemst1.bin`, `golden\modemst2.bin`, `golden\fsg.bin`, `golden\fsc.bin` — read-only one-time snapshots.
- `active\modemst1.bin`, `active\modemst2.bin` — Windows-private CoW copies created once from `golden\` if missing (never overwritten unless `--reset-cow` is passed).
- `fsg` and `fsc` — strictly read-only; all write IOVECs are rejected with `QMI_ERR_ACCESS_DENIED (0x0052)`.

## Live-Verified Architecture (Windows 11 ARM64 22H2 & 26H2 `26300.10253`)

100% independent, open-source Windows 11 ARM64 cellular data, SMS, Dual-SIM, and VoLTE/IMS stack on SM7325 / Snapdragon X53 5G (verified live on real 4G LTE with dual-stack IPv4 + IPv6 `ping` 0% loss, 0 malformed/dropped IPA frames, and 0 writes to UFS LUN 1–5 under `EpiUfsGuard`):

- **`EpiRmtfsMem.sys` (`v1.0.0.3`) + `epirmtfs.exe`** — 3-VMID (`{HLOS(3), MSS_MSA(15), NAV(0x2B)}`) `< 4 GiB` DMA buffer + SSR-safe Copy-on-Write QMI `RMTFS (0x0E)` server (zero UFS LUN 1–5 writes).
- **`EpiIpa.sys` (`v1.0.0.15`, `ACPI\QCOM0A6A\0`)** (`src/ipa/`, `src/common/ipa_hw_v4_11.hxx`, `src/common/epiipa_ioctl.h`) — Independent KMDF IPA v4.11 + GSI EE0 hardware driver with active-mode GSI/PoFx idle collapse and `IpaSocProfile`:
  - PoFx + PEP `AeoB` (602 B) + `qcsmmu7325` MMUI power voting.
  - `QcTrEE` PAS ID 15 (`C:\Windows\System32\drivers\Firmware\EpiModem\yupik_ipa_fws.elf`, legacy fallback `%ProgramData%\spacewar-modem\`) authentication + SMP2P `ipa` handshake.
  - AP EE0 GSI rings (`ep=7` `AP_COMMAND_TX`, `ep=9` `AP_LAN_RX`, `ep=2` `AP_MODEM_TX`, `ep=16` `AP_MODEM_RX`), 6/6 mandatory immediate table-init commands, exact SM7325 `ep=2`/`ep=16` QMAP Generic(4) 8-byte UL/DL framing & deaggregation, and `GUID_EPIIPA_DATA_INTERFACE` direct-call datapath.
- **`epiipaqmi.exe`** (`src/probe/epiipaqmi.cpp`, `src/common/qmi_ipa.hxx`) — QMI `IPA (0x0031)` AP server (`inst=1`) + MPSS client (`node=0`) completing `INIT_MODEM_DRIVER_REQ (0x0021)` and `MASTER_DRIVER_INIT_COMPLETE_IND (0x0022)`.
- **`EpiMbb.sys` (`v1.0.0.28`, `ROOT\EPIMBB` / `IPAB\EPIMBB`)** (`src/mbb/`, `src/common/mbim_qmi_map.hxx`) — Independent KMDF `MBBCx 1.0` + `NetAdapterCx 2.2` driver:
  - Uses `qcipcrouter7325.sys` direct KMDF `QUERY_INTERFACE` (`{80932dc7-7f69-4040-9312-f9997d587c76}`) with per-session WDS IPv4/IPv6 scopes and single-writer `DrainActive` work-item serialization.
  - Full MBIM 1.0 + MBIMEx 2.0 control plane (`DMS`, `UIM` dual-SIM / DSDS, `NAS`, `DPM`, `WDA` QMAPv5, `WDS` dual-stack IPv4/IPv6 runtime config, `WMS` SMS) bound directly to `EpiIpa.sys` for zero-alloc `NET_RING` <-> IPA GSI DMA.
- **`epimodemd.exe` (`SpacewarModem` native Windows Service)** (`src/service/epimodemd.cpp`) — Installed in `C:\Program Files\EpiModem\` with `DependOnService = EpiIpa`. Keeps `AMSS` (`ConfigFlags = 1`) armed across reboots, launches `epirmtfs.exe` + `epiipaqmi.exe` (+ `epiimsd.exe`) before enabling `AMSS`, brings RF online, and ensures `WwanSvc` is running.
- **`epiimsd.exe`** — Local VoLTE / IMS voice and SMS daemon serving `\\.\pipe\SpacewarPhone` and `\\.\pipe\SpacewarMessages` alongside `spacewar-audio` CVD 2.4 / `Q6Voice`.
- **`epimodemprobe.exe`** (`src/probe/epimodemprobe.cpp`) — ARM64 QMI diagnostic & generic 3GPP WDS profile/attach CLI (`check`, `info`, `sim`, `net`, `pdc`, `ims`, `wds-profiles`, `set-attach-apn`, `wds-test-data`, `online`, `lpm`, `ssctl-restart`).

## Firmware & Service Setup (22H2 & 26H2 `26300.10253`)

- **Modem (`AMSS`) firmware image**: Place your device's reassembled `spacewar_mpss.mbn` at `C:\Windows\System32\drivers\Firmware\EpiModem\spacewar_mpss.mbn` and point the `AMSS` subsystem class key (`...\0012\AMSS\ImagePath`) to `\SystemRoot\System32\drivers\Firmware\EpiModem\spacewar_mpss.mbn` (with `yupik_ipa_fws.elf` in the same `Firmware\EpiModem\` directory).
- **Boot service (`SpacewarModem`)**: Install via `epimodemd.exe --install` (registers `SpacewarModem` with `DependOnService = EpiIpa` and `SERVICE_AUTO_START`) so `EpiIpa` and CoW `epirmtfs` are guaranteed up before `AMSS` starts.

## Build & Test

### Host x64 Unit Tests (MSVC `/W4 /WX` + ASan)
```cmd
tests\build_tests.cmd
tests\run_ipa_test.cmd
tests\run_mbb_test.cmd
tests\run_qmi_ipa_test.cmd
```

### ARM64 Release Drivers & Tools (via EWDK on `H:`)
```cmd
build_arm64.cmd
src\rmtfs_mem_sys\build_rmtfs_mem.cmd
src\ipa\build_ipa.cmd
src\mbb\build_mbb.cmd
src\probe\build_ipaqmi.cmd
```
Produces signed ARM64 packages (`EpiRmtfsMem.sys`, `EpiIpa.sys`, `EpiMbb.sys`) with 0 compiler warnings, 0 floating-point instructions, `InfVerif VALID`, and inbox-only user-mode tools (`epirmtfs.exe`, `epiipaqmi.exe`, `epiipaprobe.exe`, `epimodemprobe.exe`).

### Offline Firmware Verification (Read-Only)
```cmd
python tools\reassemble_mpss.py --image ..\stock-rom\parts\modem.img --ipa-fw ..\stock-rom\vx\firmware\yupik_ipa_fws.elf
```

## Stage Status

- **Stage 1 (Live-verified):** 4G LTE dual-stack IPv4 + IPv6 data via `EpiRmtfsMem` + `EpiIpa` + `epiipaqmi` + `EpiMbb`.
- **Stage 2 (Implemented & live-verified):** Boot auto-start `SpacewarModem` service (`DependOnService = EpiIpa`, keeping `AMSS` `ConfigFlags=1` armed across reboots), Dual-SIM subscription switching / DSDS (`QMI_NAS_BIND_SUBSCRIPTION` + `QMI_WDS_BIND_SUBSCRIPTION`), and SMS (`MBIM_UUID_SMS` ↔ QMI `WMS` + `epiimsd`).
- **Stage 3 (Implemented):** IMS / VoLTE voice (`epiimsd.exe`) integrated with `spacewar-audio` ADSP CVD 2.4 / `Q6Voice` (`spacewar-phone` / `spacewar-messages`).
