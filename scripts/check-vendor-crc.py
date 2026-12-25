#!/usr/bin/env python3
"""Check stock vendor kernel modules against a rebuilt kernel's Module.symvers.

For every vendor .ko:
  * parse ELF section headers (aarch64, LE) to read __versions (modversion_info
    entries: u64 crc + char name[56], 64 bytes each) and .modinfo (vermagic=).
  * compare each __versions entry's crc with Module.symvers' 0x<crc> for the
    same symbol.
  * compare vermagic's release part with the expected kernel release.

Exit 1 if any crc mismatch / missing symbol / vermagic mismatch.

Usage: check-vendor-crc.py --vendor-dir DIR --symvers Module.symvers \
         --kernel-release 5.4.302-qgki-g7ede20c8692e [--report out.txt]
"""
import argparse
import struct
import sys
from pathlib import Path

SHT_PROGBITS = 1


def elf_sections(data):
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('not a 64-bit little-endian ELF')
    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from('<IIQQQQ', data, off)
        secs.append({'name_off': sh_name, 'type': sh_type, 'offset': sh_offset, 'size': sh_size})
    strtab = secs[e_shstrndx]
    strdata = data[strtab['offset']:strtab['offset'] + strtab['size']]
    for s in secs:
        end = strdata.find(b'\0', s['name_off'])
        s['name'] = strdata[s['name_off']:end].decode('ascii', 'replace')
    return secs


def read_section(data, secs, name):
    for s in secs:
        if s['name'] == name:
            return data[s['offset']:s['offset'] + s['size']]
    return None


def parse_versions(blob):
    if blob is None:
        return []
    out = []
    for i in range(0, len(blob) - 63, 64):
        crc = struct.unpack_from('<Q', blob, i)[0]
        raw = blob[i + 8:i + 64].split(b'\0', 1)[0]
        name = raw.decode('ascii', 'replace')
        if name:
            out.append((name, crc))
    return out


def parse_vermagic(blob):
    if blob is None:
        return None
    for part in blob.split(b'\0'):
        if part.startswith(b'vermagic='):
            return part[len(b'vermagic='):].decode('ascii', 'replace')
    return None


def parse_symvers(path):
    syms = {}
    for line in Path(path).read_text(encoding='utf-8', errors='replace').splitlines():
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        crc_s, name, module, export = parts[0], parts[1], parts[2], parts[3]
        try:
            crc = int(crc_s, 16)
        except ValueError:
            continue
        # Prefer vmlinux exports; keep first seen otherwise.
        if name not in syms or module == 'vmlinux':
            syms[name] = (crc, module)
    return syms


def parse_versions_file(path):
    out = {}
    for line in Path(path).read_text(encoding='utf-8', errors='replace').splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[1]] = (int(parts[0], 16), 'vendor')
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--vendor-dir')
    ap.add_argument('--versions-file', help='baseline file "0xcrc symbol" (from vendor .ko __versions)')
    ap.add_argument('--symvers', required=True)
    ap.add_argument('--kernel-release', required=True)
    ap.add_argument('--report')
    args = ap.parse_args()

    rebuilt = parse_symvers(args.symvers)
    print(f'Module.symvers: {len(rebuilt)} symbols')

    if args.versions_file:
        baseline = parse_versions_file(args.versions_file)
        mismatches = []
        missing = []
        for name, (vcrc, _) in sorted(baseline.items()):
            if name not in rebuilt:
                missing.append(('vendor-baseline', name, vcrc))
            else:
                kcrc, kmod = rebuilt[name]
                if kcrc != vcrc:
                    mismatches.append(('vendor-baseline', name, vcrc, kcrc, kmod))
        print(f'vendor baseline symbols: {len(baseline)}')
        print(f'CRC mismatches: {len(mismatches)}')
        print(f'missing symbols: {len(missing)}')
        if mismatches:
            print('--- CRC MISMATCHES (vendor vs rebuilt) ---')
            for ko, name, vcrc, kcrc, kmod in mismatches[:100]:
                print(f'  {name}: vendor=0x{vcrc:08x} rebuilt=0x{kcrc:08x} ({kmod})')
        if missing:
            print('--- MISSING SYMBOLS (vendor references, not in Module.symvers) ---')
            for ko, name, vcrc in missing[:100]:
                print(f'  {name}: vendor=0x{vcrc:08x}')
        if mismatches or missing:
            print('VENDOR ABI GATE FAILED')
            raise SystemExit(1)
        print('VENDOR ABI GATE PASSED')
        return

    if not args.vendor_dir:
        print('ERROR: need --vendor-dir or --versions-file')
        raise SystemExit(1)
    syms = rebuilt

    kos = sorted(Path(args.vendor_dir).glob('*.ko'))
    if not kos:
        print('ERROR: no .ko files found')
        raise SystemExit(1)

    report_lines = []
    mismatches = []
    missing = []
    vermagic_bad = []
    total_refs = 0
    used_syms = set()
    vermagics = {}

    for ko in kos:
        data = ko.read_bytes()
        try:
            secs = elf_sections(data)
        except Exception as e:
            report_lines.append(f'{ko.name}: SKIP ({e})')
            continue
        vers = parse_versions(read_section(data, secs, '__versions'))
        vermagic = parse_vermagic(read_section(data, secs, '.modinfo'))
        vermagics[ko.name] = vermagic
        if vermagic is not None:
            rel = vermagic.split(' ', 1)[0]
            if rel != args.kernel_release:
                vermagic_bad.append((ko.name, vermagic))
        for name, crc in vers:
            total_refs += 1
            used_syms.add(name)
            if name not in syms:
                missing.append((ko.name, name, crc))
            else:
                kcrc, kmod = syms[name]
                if kcrc != crc:
                    mismatches.append((ko.name, name, crc, kcrc, kmod))

    def hx(v):
        return f'0x{v:08x}'

    print(f'vendor modules scanned: {len(kos)}')
    print(f'__versions entries checked: {total_refs} ({len(used_syms)} distinct symbols)')
    print(f'CRC mismatches: {len(mismatches)}')
    print(f'missing symbols: {len(missing)}')
    print(f'vermagic mismatches: {len(vermagic_bad)}')
    if vermagics:
        sample = sorted(set(v for v in vermagics.values() if v))
        print('vendor vermagic values:')
        for v in sample:
            print('  ' + v)

    if mismatches:
        print('--- CRC MISMATCHES (vendor vs rebuilt) ---')
        seen = set()
        for ko, name, vcrc, kcrc, kmod in mismatches:
            key = (name, vcrc, kcrc)
            if key in seen:
                continue
            seen.add(key)
            line = f'  {name}: vendor={hx(vcrc)} rebuilt={hx(kcrc)} ({kmod}) e.g. {ko}'
            print(line)
            report_lines.append(line)
    if missing:
        print('--- MISSING SYMBOLS (referenced by vendor, not in Module.symvers) ---')
        seen = set()
        for ko, name, vcrc in missing:
            if name in seen:
                continue
            seen.add(name)
            line = f'  {name}: vendor={hx(vcrc)} e.g. {ko}'
            print(line)
            report_lines.append(line)
    if vermagic_bad:
        print('--- VERMAGIC MISMATCH ---')
        for ko, vm in vermagic_bad[:10]:
            line = f'  {ko}: {vm}'
            print(line)
            report_lines.append(line)

    if args.report:
        Path(args.report).write_text('\n'.join(report_lines) + '\n', encoding='utf-8')

    if mismatches or missing or vermagic_bad:
        print('VENDOR ABI GATE FAILED')
        raise SystemExit(1)
    print('VENDOR ABI GATE PASSED')


if __name__ == '__main__':
    main()
