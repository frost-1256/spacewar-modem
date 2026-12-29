# spacewar-modem

Clean-room, open-source Windows 11 ARM64 cellular modem, IPA, MBBCx, SMS, and VoLTE/IMS bring-up stack for the Nothing Phone (1) (`spacewar`, Qualcomm SM7325 / Snapdragon 778G+ / integrated X53 5G Modem-RF).

## Dual-Boot EFS Safety Guarantee

Nothing Phone (1) dual-boots Android (LineageOS 24.0) and Windows 11 ARM64.
**`spacewar-modem` NEVER opens or writes to raw UFS LUN 5 (`modemst1`/`modemst2`/`fsg`/`fsc`).**

`epirmtfs.exe` serves QMI `RMTFS (0x0E)` strictly Copy-on-Write against local files under `%ProgramData%\spacewar-modem\efs\`:
- `golden\modemst1.bin`, `golden\modemst2.bin`, `golden\fsg.bin`, `golden\fsc.bin` — read-only one-time snapshots.
- `active\modemst1.bin`, `active\modemst2.bin` — Windows-private CoW copies created once from `golden\` if missing (never overwritten unless `--reset-cow` is passed).
- `fsg` and `fsc` — strictly read-only; all write IOVECs are rejected with `QMI_ERR_ACCESS_DENIED (0x0052)`.

## Stage 0 Scope

Stage 0 rides directly on the installed Qualcomm Windows transport (`\\.\IPC` via `qcipcrouter7325.sys`, `qcPILC`, `qcsubsys`, `qcGLINK`, `QcTftpKmdf`) so MPSS bring-up and live QMI verification require zero custom kernel drivers:

- `src/common/` — Pure C++17 host-testable protocol libraries (zero WDK/Win32 dependencies):
  - `qmi_wire.hxx` — QMI 7-byte header, packed TLV encoder/decoder, Result Code (`0x02`) parser.
  - `qmi_services.hxx` — Verified SM7325 QMI service IDs and builders/parsers for `DMS`, `UIM`, `NAS`, `PDC`, `IMSA`, `SERVREG_NOTIF` (Stage 0) plus `DPM`, `WDA`, `WDS` (Stage 1 prep).
  - `rmtfs_cow.hxx` — QMI `RMTFS (0x0E)` CSI server state machine and CoW file store.
  - `qmap_wire.hxx` — QMAP v4/v5 4-byte header, 8-byte CSUM offload headers, control packets, and DL aggregated-frame demuxer (Stage 1 prep).
  - `mbim_wire.hxx` — MBIM 1.0 / MBIMEx framing, 4-byte-aligned offset/size builder/validator, and core CID serializers (Stage 1 prep).
- `src/transport/` — Windows `\\.\IPC` client + CSI server (`RegisterServer`/`RemoveServer`) transport behind an abstract `IIpcTransport` interface (swappable to OSS QRTR in Stage 4 / Tier 3).
- `src/rmtfs/epirmtfs.cpp` — Stage 0 ARM64 user-mode QMI `RMTFS (0x0E)` CoW EFS server.
- `src/probe/epimodemprobe.cpp` — Stage 0 ARM64 read-only QMI diagnostic CLI (`check`, `info`, `sim`, `net`, `pdc`, `ims`, `all`).
- `tools/reassemble_mpss.py` — Offline read-only verifier and reassembler for stock `modem.mdt + modem.b00..b28` -> `spacewar_mpss.mbn` (verifies all SHA-384 segment digests against `modem.b01`, inspects `modemr.jsn` and `yupik_ipa_fws.elf`). Never embeds or commits firmware.

## Build & Test

### Host x64 Unit Tests (MSVC `/W4 /WX` + ASan)
```cmd
tests\build_tests.cmd
```

### ARM64 Release Binaries (via EWDK on `H:`)
```cmd
build_arm64.cmd
```
Produces `build\arm64\epirmtfs.exe` and `build\arm64\epimodemprobe.exe` (statically linked CRT, inbox-only DLL imports).

### Offline Firmware Verification (Read-Only)
```cmd
python tools\reassemble_mpss.py --image ..\stock-rom\parts\modem.img --ipa-fw ..\stock-rom\vx\firmware\yupik_ipa_fws.elf
```

## Stage 0 Live Bring-Up Checklist

1. Extract stock `modem.img` EFS snapshot (`modemst1.bin`, `modemst2.bin`, `fsg.bin`, `fsc.bin`) once from Android/recovery into `%ProgramData%\spacewar-modem\efs\golden\`.
2. Reassemble `spacewar_mpss.mbn` offline (`--out <path outside repo>`) and verify all 30 SHA-384 digests pass.
3. Start `epirmtfs.exe --verbose` (with `--shared-pa` / `--shared-size` once `MPSS_EFS` carveout or `EpiRmtfsMem` PA is confirmed, or `--dry-run` for logging).
4. Enable `ACPI\QCOM0A1C` (`AMSS`) manually with `spacewar_mpss.mbn` staged (keeping `ConfigFlags=1` at boot until proven stable).
5. Run `epimodemprobe.exe check` and `epimodemprobe.exe all` to verify `SERVREG_NOTIF`, `DMS` IMEI/rev, `UIM` dual-SIM status, `NAS` LTE/5G NR signal, `PDC` MBN list, and `IMSA` status.
