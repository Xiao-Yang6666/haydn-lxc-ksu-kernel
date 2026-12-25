#!/usr/bin/env python3
"""Splice a raw ARM64 Image into a v3 boot.img, keeping the stock ramdisk bytes.

Usage: build_boot_v3.py <stock_boot.img> <Image> <out_boot.img>

- Reads the stock v3 header (4096 bytes), kernel_size / ramdisk_size.
- Replaces only kernel_size and ramdisk_size in the header (bytes 8..16).
- Writes header + Image padded to 4096 + stock ramdisk (unaligned bytes, padded to 4096).
- AVB footer from the stock image is NOT copied (device is unlocked, orange state).
"""
import struct
import sys

PAGE = 4096


def align(n):
    return (n + PAGE - 1) & ~(PAGE - 1)


def main():
    base, image, out = sys.argv[1:4]
    with open(base, 'rb') as f:
        header = f.read(PAGE)
        if header[:8] != b'ANDROID!':
            raise SystemExit('baseline: bad boot magic')
        kernel_size, ramdisk_size, _, header_size = struct.unpack_from('<4I', header, 8)
        version, = struct.unpack_from('<I', header, 40)
        if version != 3:
            raise SystemExit(f'baseline: expected boot header v3, got {version}')
        f.seek(PAGE + align(kernel_size))
        ramdisk = f.read(ramdisk_size)
        if len(ramdisk) != ramdisk_size:
            raise SystemExit('baseline: truncated ramdisk')
    with open(image, 'rb') as f:
        kernel = f.read()
    if kernel[0x38:0x3c] != b'ARM\x64':
        raise SystemExit('Image: missing ARM64 magic at 0x38')
    new_header = bytearray(header)
    struct.pack_into('<I', new_header, 8, len(kernel))
    struct.pack_into('<I', new_header, 12, len(ramdisk))
    with open(out, 'wb') as f:
        f.write(new_header)
        f.write(kernel)
        f.write(b'\x00' * (align(len(kernel)) - len(kernel)))
        f.write(ramdisk)
        f.write(b'\x00' * (align(len(ramdisk)) - len(ramdisk)))
    print(f'header v3: kernel_size {kernel_size} -> {len(kernel)}, ramdisk_size {ramdisk_size} (unchanged bytes)')
    print(f'wrote {out}')


if __name__ == '__main__':
    main()
