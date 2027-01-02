# spacewar-modem

Clean-room, open-source Windows 11 ARM64 cellular modem, IPA, MBBCx, Dual-SIM, SMS, and VoLTE/IMS stack for the Nothing Phone (1) (`spacewar`, Qualcomm SM7325 / Snapdragon 778G+ / X53 5G). Verified on Windows 11 ARM64 22H2 and 26H2 (`26300.10253`).

## Dual-Boot EFS Safety Guarantee

Nothing Phone (1) dual-boots Android (LineageOS 24.0) and Windows 11 ARM64. **`spacewar-modem` NEVER opens or writes to raw UFS LUN 5 (`modemst1`/`modemst2`/`fsg`/`fsc`)** — verified with 0 writes to UFS LUN 1–5 alongside `EpiUfsGuard` (`spacewar-ufs-guard`).

`epirmtfs.exe` serves QMI `RMTFS (0x0E)` strictly Copy-on-Write against local files under `%ProgramData%\EpiModem\efs\` (legacy fallback: `%ProgramData%\spacewar-modem\efs\`):
- `golden\modemst1.bin`, `golden\modemst2.bin`, `golden\fsg.bin`, `golden\fsc.bin` — read-only one-time snapshots.
- `active\modemst1.bin`, `active\modemst2.bin` — Windows-private CoW copies initialized once from `golden\` if missing (never overwritten unless `--reset-cow` is passed).
- `fsg` and `fsc` — strictly read-only; all write IOVECs are rejected with `QMI_ERR_ACCESS_DENIED (0x0052)`.

## Architecture

- **`EpiRmtfsMem.sys` (`v1.0.0.3`) + `epirmtfs.exe`**: 3-VMID (`{HLOS(3), MSS_MSA(15), NAV(0x2B)}`) `< 4 GiB` DMA buffer and SSR-safe Copy-on-Write QMI `RMTFS (0x0E)` server.
- **`EpiIpa.sys` (`v1.0.0.15`, `ACPI\QCOM0A6A\0`)** (`src/ipa/`): KMDF IPA v4.11 + GSI EE0 hardware driver with active-mode GSI/PoFx idle collapse, PEP `AeoB` + `qcsmmu7325` MMUI voting, `QcTrEE` PAS ID 15 firmware auth (`yupik_ipa_fws.elf`) + SMP2P `ipa` handshake, QMAP Generic(4) UL/DL framing on GSI `ep=2`/`ep=16`, and `GUID_EPIIPA_DATA_INTERFACE` direct datapath.
- **`epiipaqmi.exe`** (`src/probe/epiipaqmi.cpp`): QMI `IPA (0x0031)` AP server (`inst=1`) + MPSS client (`node=0`) completing `INIT_MODEM_DRIVER_REQ (0x0021)` and `MASTER_DRIVER_INIT_COMPLETE_IND (0x0022)`.
- **`EpiMbb.sys` (`v1.0.0.28`, `ROOT\EPIMBB` / `IPAB\EPIMBB`)** (`src/mbb/`): KMDF `MBBCx 1.0` + `NetAdapterCx 2.2` driver using `qcipcrouter7325.sys` `QUERY_INTERFACE` (`{80932dc7-7f69-4040-9312-f9997d587c76}`). Implements MBIM 1.0 + MBIMEx 2.0 (`DMS`, `UIM` Dual-SIM / DSDS, `NAS`, `DPM`, `WDA` QMAPv5, `WDS` dual-stack IPv4/IPv6, `WMS` SMS) bound directly to `EpiIpa.sys` for zero-alloc `NET_RING` <-> IPA GSI DMA.
- **`epimodemd.exe` (`SpacewarModem` Windows Service)** (`src/service/epimodemd.cpp`): Installed in `C:\Program Files\EpiModem\` with `DependOnService = EpiIpa`. Keeps `AMSS` (`ConfigFlags = 1`) armed across reboots, starts `epirmtfs.exe`, `epiipaqmi.exe`, and `epiimsd.exe` before enabling `AMSS`, brings RF online, and ensures `WwanSvc` is running.
- **`epiimsd.exe`**: Local VoLTE / IMS voice and SMS daemon serving `\\.\pipe\SpacewarPhone` (`spacewar-phone`) and `\\.\pipe\SpacewarMessages` (`spacewar-messages`) integrated with `spacewar-audio` CVD 2.4 / `Q6Voice`.
- **`epimodemprobe.exe`** (`src/probe/epimodemprobe.cpp`): ARM64 QMI diagnostic & 3GPP WDS CLI (`check`, `info`, `sim`, `net`, `pdc`, `ims`, `wds-profiles`, `set-attach-apn`, `wds-test-data`, `online`, `lpm`, `ssctl-restart`).

## Firmware & Service Setup (22H2 & 26H2 `26300.10253`)

- **Modem & IPA firmware:** Place your device's reassembled `spacewar_mpss.mbn` and `yupik_ipa_fws.elf` in `C:\Windows\System32\drivers\Firmware\EpiModem\` (legacy IPA fallback: `%ProgramData%\spacewar-modem\`), and point the `AMSS` subsystem class key (`...\0012\AMSS\ImagePath`) to `\SystemRoot\System32\drivers\Firmware\EpiModem\spacewar_mpss.mbn`.
- **Boot service (`SpacewarModem`):** Register via `epimodemd.exe --install` (`DependOnService = EpiIpa`, `SERVICE_AUTO_START`) so `EpiIpa` and CoW `epirmtfs` are running before `AMSS` boots.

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

### Offline Firmware Verification (Read-Only)
```cmd
python tools\reassemble_mpss.py --image ..\stock-rom\parts\modem.img --ipa-fw ..\stock-rom\vx\firmware\yupik_ipa_fws.elf
```

## License

MIT — see [LICENSE](LICENSE).
