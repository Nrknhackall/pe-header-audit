"""Read-only structural checks for Windows PE image headers."""
from __future__ import annotations
import argparse
import json
import struct
from pathlib import Path

MACHINES = {0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM", 0x01C4: "ARMv7", 0xAA64: "ARM64"}
SUBSYSTEMS = {0: "unknown", 1: "native", 2: "windows-gui", 3: "windows-console", 5: "os2-console", 7: "posix-console", 9: "windows-ce-gui", 10: "efi-application", 11: "efi-boot-driver", 12: "efi-runtime-driver", 13: "efi-rom", 14: "xbox", 16: "windows-boot-application"}
MAX_SECTIONS = 96

class PEFormatError(ValueError):
    """Input cannot be safely interpreted as a PE image."""

def inspect_bytes(data: bytes) -> dict:
    issues: list[str] = []
    if len(data) < 64:
        raise PEFormatError("truncated_dos_header")
    if data[:2] != b"MZ":
        raise PEFormatError("missing_mz_signature")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset > len(data) or len(data) - pe_offset < 24:
        raise PEFormatError("pe_header_out_of_bounds")
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise PEFormatError("missing_pe_signature")
    coff = pe_offset + 4
    machine, sections = struct.unpack_from("<HH", data, coff)
    optional_size = struct.unpack_from("<H", data, coff + 16)[0]
    if sections > MAX_SECTIONS:
        issues.append("section_count_over_loader_limit")
    optional = coff + 20
    table = optional + optional_size
    if table > len(data):
        raise PEFormatError("optional_header_out_of_bounds")
    magic = None
    subsystem = None
    if optional_size:
        if optional_size < 2:
            raise PEFormatError("optional_header_too_short")
        magic = struct.unpack_from("<H", data, optional)[0]
        if magic not in (0x10B, 0x20B):
            raise PEFormatError("unsupported_optional_magic")
        minimum_size = 96 if magic == 0x10B else 112
        if optional_size < minimum_size:
            raise PEFormatError("optional_header_too_short")
        subsystem = struct.unpack_from("<H", data, optional + 68)[0]
    else:
        issues.append("optional_header_missing")
    table_size = sections * 40
    if table_size > len(data) - table:
        raise PEFormatError("section_table_out_of_bounds")
    section_records = []
    for index in range(sections):
        pos = table + index * 40
        raw_size, raw_ptr = struct.unpack_from("<II", data, pos + 16)
        if raw_size and (raw_ptr > len(data) or raw_size > len(data) - raw_ptr):
            issues.append("section_raw_data_out_of_bounds")
        section_records.append({"raw_size": raw_size, "raw_offset": raw_ptr})
    return {"file_size": len(data), "machine": MACHINES.get(machine, f"unknown-0x{machine:04x}"), "section_count": sections, "optional_magic": f"0x{magic:04x}" if magic is not None else None, "subsystem": SUBSYSTEMS.get(subsystem, f"unknown-{subsystem}") if subsystem is not None else None, "sections": section_records, "issues": sorted(set(issues)), "structurally_parseable": not issues}

def inspect_file(path: Path) -> dict:
    # Read only the selected file; the parser does not load or execute it through the OS.
    return inspect_bytes(path.read_bytes())

def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect PE headers without executing the file.")
    parser.add_argument("file", type=Path, help="PE image to inspect")
    args = parser.parse_args()
    try:
        result = inspect_file(args.file)
    except (OSError, PEFormatError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=True))
        return 2
    print(json.dumps({"ok": True, **result}, ensure_ascii=True, indent=2))
    return 1 if result["issues"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
