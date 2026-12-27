# PE Header Audit

A small, read-only Python CLI that inspects structural metadata in Windows PE images: DOS/PE signatures, COFF machine and section count, PE32/PE32+ optional-header magic, subsystem, and section raw-data bounds. It never launches the input file and does not modify it.

## Requirements

Python 3.10 or newer; standard library only.

## Usage

```powershell
py -3.12 .\pe_header_audit.py .\example.exe
py -3.12 -m unittest discover -s tests -v
```

JSON output contains stable issue codes. Exit code is 0 when no structural issue is found, 1 when parsed headers contain flagged issues, and 2 when input cannot be safely parsed or read. This is a narrow structural inspection, not a malware scanner or a guarantee that Windows can load the image. Do not use file metadata as authorization to execute a binary.

The parser follows the documented PE layout: the DOS header's `e_lfanew` locates the PE signature, section headers follow the optional header, and the optional-header subsystem field is at offset 68. See [Microsoft PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

The fixed optional-header portion must be at least 96 bytes for PE32 or 112 bytes for PE32+, before any variable data-directory entries.
