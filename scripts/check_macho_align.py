#!/usr/bin/env python3
"""Fails when a Mach-O file's symbol or string table is not on 8 bytes: Xcode 27's ld refuses such a library.

rustc's own strip moves the string table by four bytes when the table before it has an odd number of entries.
"""
import struct
import sys

LC_SYMTAB = 2


def misaligned(path):
    with open(path, "rb") as file:
        data = file.read()
    slices = [0]
    if data[:4] == b"\xca\xfe\xba\xbe":
        count = struct.unpack(">I", data[4:8])[0]
        slices = [struct.unpack(">5I", data[8 + 20 * i:28 + 20 * i])[2] for i in range(count)]
    found = False
    for start in slices:
        if data[start:start + 4] != b"\xcf\xfa\xed\xfe":
            raise SystemExit(f"{path}: not a 64-bit Mach-O file")
        at = start + 32
        for _ in range(struct.unpack("<I", data[start + 16:start + 20])[0]):
            command, size = struct.unpack("<2I", data[at:at + 8])
            if command == LC_SYMTAB:
                symbols, _, strings, _ = struct.unpack("<4I", data[at + 8:at + 24])
                if symbols % 8 or strings % 8:
                    print(f"{path}: symbols at {symbols:#x}, strings at {strings:#x}: not on 8 bytes")
                    found = True
            at += size
    return found


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: check_macho_align.py <file>...")
    sys.exit(any([misaligned(path) for path in sys.argv[1:]]))
