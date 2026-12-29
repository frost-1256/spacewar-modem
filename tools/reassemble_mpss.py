#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline read-only MPSS firmware verifier and reassembler for Nothing Phone (1) (spacewar / SM7325).

Capabilities:
  1. Reads split modem firmware (modem.mdt + modem.b00..bNN) directly from a raw FAT16 modem.img
     OR from an extracted directory (strictly read-only).
  2. Cryptographically verifies every ELF32 program-header segment's SHA-384 digest against the
     Qualcomm MBN v6 hash table in modem.b01.
  3. Optionally writes the reassembled single-file spacewar_mpss.mbn ONLY when --out is provided
     (refuses to write inside a git repository unless --force-in-repo is explicitly passed).
  4. Inspects modemr.jsn (PD service registry), counts stock mcfg_sw/mcfg_hw carrier MBNs, and
     inspects yupik_ipa_fws.elf (ELF32 phdrs + SHA-384 hash verification).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Minimal strictly read-only FAT16 + VFAT LFN reader (stdlib only)
# ---------------------------------------------------------------------------
class ReadOnlyFat16:
    def __init__(self, image_path: Path) -> None:
        self._fp = image_path.open("rb")
        bpb = self._fp.read(512)
        if len(bpb) < 512:
            raise ValueError("Image shorter than 512 bytes")
        (
            self.bps,
            self.spc,
            self.rsvd,
            self.nfats,
            self.root_cnt,
            _tot16,
            _media,
            self.spf,
        ) = struct.unpack_from("<HBHBHHBH", bpb, 11)
        if self.bps == 0 or self.spc == 0 or self.spf == 0:
            raise ValueError("Invalid FAT16 BPB")
        self.root_off = (self.rsvd + self.nfats * self.spf) * self.bps
        self.data_off = self.root_off + self.root_cnt * 32
        self._fp.seek(self.rsvd * self.bps)
        fat_raw = self._fp.read(self.spf * self.bps)
        self._fat = struct.unpack(f"<{len(fat_raw) // 2}H", fat_raw)

    def close(self) -> None:
        self._fp.close()

    def __enter__(self) -> "ReadOnlyFat16":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _read_chain(self, cluster: int, size: Optional[int] = None) -> bytes:
        chunks: List[bytes] = []
        seen = set()
        clu = cluster
        while 2 <= clu < 0xFFF8:
            if clu in seen:
                raise ValueError(f"FAT loop at cluster {clu}")
            seen.add(clu)
            self._fp.seek(self.data_off + (clu - 2) * self.spc * self.bps)
            chunks.append(self._fp.read(self.spc * self.bps))
            clu = self._fat[clu]
        data = b"".join(chunks)
        return data if size is None else data[:size]

    @staticmethod
    def _parse_dir(buf: bytes) -> Dict[str, Tuple[int, int, int]]:
        entries: Dict[str, Tuple[int, int, int]] = {}
        lfn: List[Tuple[int, bytes]] = []
        for off in range(0, len(buf), 32):
            e = buf[off : off + 32]
            if len(e) < 32 or e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn.clear()
                continue
            attr = e[11]
            if attr == 0x0F:
                chars = e[1:11] + e[14:26] + e[28:32]
                lfn.append((e[0] & 0x3F, chars))
                continue
            if lfn:
                lfn.sort(key=lambda x: x[0])
                raw = b"".join(c for _, c in lfn)
                name = raw.decode("utf-16le", "replace").split("\x00")[0]
                lfn.clear()
            else:
                base = e[0:8].decode("ascii", "replace").strip()
                ext = e[8:11].decode("ascii", "replace").strip()
                name = f"{base}.{ext}" if ext else base
            if name in (".", ".."):
                continue
            clu = struct.unpack_from("<H", e, 26)[0]
            sz = struct.unpack_from("<I", e, 28)[0]
            entries[name.lower()] = (attr, clu, sz)
        return entries

    def list_dir(self, path: str) -> Dict[str, Tuple[int, int, int]]:
        self._fp.seek(self.root_off)
        cur = self._parse_dir(self._fp.read(self.root_cnt * 32))
        parts = [p.lower() for p in path.strip("/").split("/") if p]
        for part in parts:
            if part not in cur:
                raise FileNotFoundError(f"Path not found in FAT16 image: {path}")
            attr, clu, _sz = cur[part]
            if not (attr & 0x10):
                raise NotADirectoryError(f"Not a directory: {part}")
            cur = self._parse_dir(self._read_chain(clu))
        return cur

    def read_file(self, path: str) -> bytes:
        parts = [p.lower() for p in path.strip("/").split("/") if p]
        parent = "/".join(parts[:-1])
        entries = self.list_dir(parent)
        name = parts[-1]
        if name not in entries:
            raise FileNotFoundError(f"File not found in FAT16 image: {path}")
        attr, clu, sz = entries[name]
        if attr & 0x10:
            raise IsADirectoryError(f"Path is a directory: {path}")
        return self._read_chain(clu, sz)

    def count_files_under(self, path: str, suffix: str = ".mbn") -> int:
        count = 0
        try:
            entries = self.list_dir(path)
        except FileNotFoundError:
            return 0
        for name, (attr, clu, _sz) in entries.items():
            if attr & 0x10:
                count += self._count_in_cluster(clu, suffix)
            elif name.endswith(suffix):
                count += 1
        return count

    def _count_in_cluster(self, clu: int, suffix: str) -> int:
        count = 0
        entries = self._parse_dir(self._read_chain(clu))
        for name, (attr, child_clu, _sz) in entries.items():
            if attr & 0x10:
                count += self._count_in_cluster(child_clu, suffix)
            elif name.endswith(suffix):
                count += 1
        return count


# ---------------------------------------------------------------------------
# ELF32 + Qualcomm MBN v6 SHA-384 segment verification
# ---------------------------------------------------------------------------
PT_LOAD = 1
PF_OS_SEGMENT_TYPE_MASK = 0x07000000
PF_OS_HASH_SEGMENT = 0x02000000


def parse_elf32(buf: bytes) -> Tuple[int, int, List[Tuple[int, int, int, int, int, int, int, int]]]:
    if len(buf) < 52 or buf[0:4] != b"\x7fELF" or buf[4] != 1 or buf[5] != 1:
        raise ValueError("Not a little-endian ELF32 image")
    e_machine = struct.unpack_from("<H", buf, 18)[0]
    e_entry, e_phoff = struct.unpack_from("<II", buf, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", buf, 42)
    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        phdrs.append(struct.unpack_from("<8I", buf, off))
    return e_machine, e_entry, phdrs


def parse_mbn_hash_table(hash_seg: bytes, phnum: int) -> Tuple[int, int, int, bytes]:
    """Returns (mbn_version, digest_len, table_offset, table_bytes)."""
    if len(hash_seg) < 48:
        raise ValueError("Hash segment too short")
    hdr = struct.unpack_from("<12I", hash_seg, 0)
    mbn_ver = hdr[1]
    if mbn_ver == 6:
        code_size = hdr[5]
        qti_meta_sz = hdr[10]
        oem_meta_sz = hdr[11]
        table_off = 48 + qti_meta_sz + oem_meta_sz
    elif mbn_ver in (3, 5):
        code_size = hdr[5]
        table_off = 40
    else:
        raise ValueError(f"Unsupported MBN hash header version: {mbn_ver}")

    if code_size == phnum * 48:
        digest_len = 48  # SHA-384
    elif code_size == phnum * 32:
        digest_len = 32  # SHA-256
    else:
        raise ValueError(f"Unexpected hash table size {code_size} for {phnum} phdrs")

    table_end = table_off + code_size
    if table_end > len(hash_seg):
        raise ValueError(f"Hash table [{table_off}:{table_end}] exceeds hash segment ({len(hash_seg)} B)")
    return mbn_ver, digest_len, table_off, hash_seg[table_off:table_end]


def verify_and_optionally_reassemble_mpss(
    loader,
    out_path: Optional[Path],
    verbose: bool,
) -> bool:
    mdt = loader("modem.mdt")
    e_machine, e_entry, phdrs = parse_elf32(mdt)
    b01 = loader("modem.b01")
    mbn_ver, digest_len, table_off, hash_tbl = parse_mbn_hash_table(b01, len(phdrs))
    algo_name = "SHA-384" if digest_len == 48 else "SHA-256"
    hash_fn = hashlib.sha384 if digest_len == 48 else hashlib.sha256

    pt_load = [p for p in phdrs if p[0] == PT_LOAD and p[5] > 0]
    min_pa = min(p[3] for p in pt_load)
    max_pa = max(p[3] + p[5] for p in pt_load)
    total_file_size = max(p[1] + p[4] for p in phdrs if p[4] > 0)

    print(f"[MPSS] ELF32 e_machine=0x{e_machine:X} e_entry=0x{e_entry:08X} phdrs={len(phdrs)}")
    print(f"[MPSS] MBN v{mbn_ver} hash table: {algo_name} x {len(phdrs)} @ modem.b01+0x{table_off:X}")
    print(f"[MPSS] PT_LOAD PA span: 0x{min_pa:08X}..0x{max_pa:08X} (0x{max_pa - min_pa:08X} = {(max_pa - min_pa) / (1024*1024):.2f} MiB)")
    print(f"[MPSS] Reassembled MBN size: {total_file_size:,} bytes (0x{total_file_size:X})")

    # Verify every single phdr hash entry.
    all_ok = True
    verified = 0
    zero_segments = 0
    segments_data: Dict[int, bytes] = {}
    for idx, (p_type, p_off, _p_va, p_pa, p_filesz, p_memsz, p_flags, _p_align) in enumerate(phdrs):
        expected = hash_tbl[idx * digest_len : (idx + 1) * digest_len]
        is_hash_seg = (p_flags & PF_OS_SEGMENT_TYPE_MASK) == PF_OS_HASH_SEGMENT
        if is_hash_seg:
            seg = loader(f"modem.b{idx:02d}")
            segments_data[idx] = seg
            ok = expected == (b"\x00" * digest_len)
            status = "OK (hash-seg zero slot)" if ok else "FAIL (hash-seg slot non-zero)"
        elif p_filesz == 0:
            ok = expected == (b"\x00" * digest_len)
            zero_segments += 1
            status = "OK (empty/BSS)" if ok else "FAIL (empty slot non-zero)"
        else:
            seg = loader(f"modem.b{idx:02d}")
            if len(seg) != p_filesz:
                ok = False
                status = f"FAIL (len {len(seg)} != p_filesz {p_filesz})"
            else:
                segments_data[idx] = seg
                actual = hash_fn(seg).digest()
                ok = actual == expected
                status = "OK" if ok else "FAIL (digest mismatch)"

        if ok:
            verified += 1
        else:
            all_ok = False
        if verbose or not ok:
            print(f"  seg[{idx:02d}] off=0x{p_off:08X} pa=0x{p_pa:08X} filesz=0x{p_filesz:07X} memsz=0x{p_memsz:07X} -> {status}")

    print(f"[MPSS] Hash verification: {verified}/{len(phdrs)} segments PASSED ({zero_segments} BSS/zero segments)")

    if out_path is not None:
        if not all_ok:
            print("[MPSS] ERROR: Refusing to write reassembled MBN because hash verification failed!", file=sys.stderr)
            return False
        out_buf = bytearray(total_file_size)
        for idx, (_pt, p_off, _pv, _pp, p_filesz, _pm, _pfl, _pa) in enumerate(phdrs):
            if idx in segments_data:
                seg = segments_data[idx]
                out_buf[p_off : p_off + len(seg)] = seg
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(out_buf)
        mbn_sha = hashlib.sha256(out_buf).hexdigest()
        print(f"[MPSS] Wrote reassembled MBN: {out_path} ({len(out_buf):,} bytes, SHA-256={mbn_sha})")

    return all_ok


def inspect_ipa_fw(ipa_path: Path) -> bool:
    data = ipa_path.read_bytes()
    e_machine, e_entry, phdrs = parse_elf32(data)
    print(f"\n[IPA FW] {ipa_path.name} ({len(data):,} bytes) ELF32 e_machine=0x{e_machine:X} entry=0x{e_entry:08X} phdrs={len(phdrs)}")
    hash_ph = None
    for idx, (pt, po, pv, pp, pf, pm, pfl, _pa) in enumerate(phdrs):
        is_hash = (pfl & PF_OS_SEGMENT_TYPE_MASK) == PF_OS_HASH_SEGMENT
        if is_hash:
            hash_ph = (idx, po, pf)
        print(f"  ph[{idx}] type={pt} off=0x{po:06X} va=0x{pv:08X} pa=0x{pp:08X} filesz=0x{pf:05X} memsz=0x{pm:05X} flags=0x{pfl:08X}")
    if hash_ph is not None:
        _hidx, ho, hf = hash_ph
        hash_seg = data[ho : ho + hf]
        mbn_ver, digest_len, table_off, hash_tbl = parse_mbn_hash_table(hash_seg, len(phdrs))
        hash_fn = hashlib.sha384 if digest_len == 48 else hashlib.sha256
        passed = 0
        for idx, (_pt, po, _pv, _pp, pf, _pm, pfl, _pa) in enumerate(phdrs):
            expected = hash_tbl[idx * digest_len : (idx + 1) * digest_len]
            if (pfl & PF_OS_SEGMENT_TYPE_MASK) == PF_OS_HASH_SEGMENT or pf == 0:
                ok = expected == (b"\x00" * digest_len)
            else:
                ok = hash_fn(data[po : po + pf]).digest() == expected
            if ok:
                passed += 1
        print(f"[IPA FW] MBN v{mbn_ver} hash verification: {passed}/{len(phdrs)} PASSED (table @ +0x{table_off:X})")
        return passed == len(phdrs)
    return True


def is_inside_git_repo(path: Path) -> bool:
    cur = path.resolve().parent
    while True:
        if (cur / ".git").exists() or (cur / "src" / "common" / "qmi_wire.hxx").exists():
            return True
        if cur.parent == cur:
            return False
        cur = cur.parent


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify and reassemble SM7325 MPSS split firmware (modem.mdt + b00..b28).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--image", type=Path, help="Path to raw FAT16 stock modem.img (opened strictly read-only)")
    src.add_argument("--dir", type=Path, help="Path to extracted image/ directory containing modem.mdt & modem.b*")
    ap.add_argument("--ipa-fw", type=Path, help="Optional path to yupik_ipa_fws.elf for ELF/hash inspection")
    ap.add_argument("--out", type=Path, help="Optional output path for reassembled spacewar_mpss.mbn (omit for verify-only)")
    ap.add_argument("--force-in-repo", action="store_true", help="Allow --out inside a git repository (not recommended)")
    ap.add_argument("--verbose", action="store_true", help="Print every individual ELF segment verification line")
    args = ap.parse_args()

    if args.out is not None and not args.force_in_repo and is_inside_git_repo(args.out):
        print("ERROR: Refusing to write firmware MBN inside repository tree (pass an external path or --force-in-repo).", file=sys.stderr)
        return 2

    all_ok = True
    if args.image is not None:
        with ReadOnlyFat16(args.image) as fat:
            all_ok &= verify_and_optionally_reassemble_mpss(lambda name: fat.read_file(f"image/{name}"), args.out, args.verbose)
            try:
                jsn = json.loads(fat.read_file("image/modemr.jsn").decode("utf-8"))
                sr = jsn.get("sr_domain", {})
                sr_svc = jsn.get("sr_service", [])
                dom_path = f"{sr.get('soc', '?')}/{sr.get('domain', '?')}/{sr.get('subdomain', '?')}"
                inst = int(sr.get("qmi_instance_id", 0))
                svcs = [f"{s.get('provider', '?')}/{s.get('service', '?')}" for s in sr_svc]
                print(f"\n[modemr.jsn] path={dom_path} qmi_instance_id={inst} (0x{inst:X}) services={svcs}")
            except Exception as exc:
                print(f"\n[modemr.jsn] not available: {exc}")

            sw_cnt = fat.count_files_under("image/modem_pr/mcfg/configs/mcfg_sw", ".mbn")
            hw_cnt = fat.count_files_under("image/modem_pr/mcfg/configs/mcfg_hw", ".mbn")
            print(f"[MCFG] Stock carrier configs in modem.img: mcfg_sw={sw_cnt} MBNs, mcfg_hw={hw_cnt} MBNs")
    else:
        all_ok &= verify_and_optionally_reassemble_mpss(lambda name: (args.dir / name).read_bytes(), args.out, args.verbose)
        jsn_path = args.dir / "modemr.jsn"
        if jsn_path.exists():
            jsn = json.loads(jsn_path.read_text(encoding="utf-8"))
            sr = jsn.get("sr_domain", {})
            dom_path = f"{sr.get('soc', '?')}/{sr.get('domain', '?')}/{sr.get('subdomain', '?')}"
            inst = int(sr.get("qmi_instance_id", 0))
            print(f"\n[modemr.jsn] path={dom_path} qmi_instance_id={inst} (0x{inst:X})")

    if args.ipa_fw is not None:
        all_ok &= inspect_ipa_fw(args.ipa_fw)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
