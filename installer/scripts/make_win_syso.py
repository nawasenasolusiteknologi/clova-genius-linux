#!/usr/bin/env python3
"""
Generate a valid Windows x86_64 COFF resource object (.syso) embedding an
RT_MANIFEST (ID 1) with:
  - UAC requireAdministrator (for WinUSB driver install & Windows RNDIS IP netsh)
  - Microsoft.Windows.Common-Controls 6.0.0.0 (modern Win10/11 visual styles)
  - PerMonitorV2 DPI awareness

Pure Python — requires zero windres/MinGW/rsrc external tools.
Go's linker automatically links any *_windows_amd64.syso file in cmd/installer/.
"""
import os
import re
import struct
import sys

# Single source of truth for the release version: internal/edition/edition.go.
# The manifest description is what Windows shows in the UAC prompt and the file
# properties dialog, so a version bump must not leave it stale.
_HERE = os.path.dirname(os.path.abspath(__file__))
_EDITION_GO = os.path.join(_HERE, os.pardir, "internal", "edition", "edition.go")


def edition_version() -> str:
    with open(_EDITION_GO, "r", encoding="utf-8") as f:
        match = re.search(r'^const Version = "([^"]+)"', f.read(), re.MULTILINE)
    if not match:
        raise SystemExit(f"ERROR: could not read Version from {_EDITION_GO}")
    return match.group(1)


MANIFEST_XML = ("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="Clova.Xiaozhi.Installer" type="win32"/>
  <description>Clova Xiaozhi Edition v__VERSION__ Windows 64-bit Installer</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
""" .replace("__VERSION__", edition_version())).encode("utf-8")


def build_rsrc_coff_amd64(manifest: bytes) -> bytes:
    # Build .rsrc section:
    # Level 1 (Type): RT_MANIFEST = 24
    # Level 2 (Name): ID = 1
    # Level 3 (Lang): 0x0409 (en-US)
    # IMAGE_RESOURCE_DIRECTORY = 16 bytes, IMAGE_RESOURCE_DIRECTORY_ENTRY = 8 bytes
    # IMAGE_RESOURCE_DATA_ENTRY = 16 bytes
    # Layout in .rsrc:
    #   0x00: dir1 (16) + entry1 (8) = 24 bytes
    #   0x18: dir2 (16) + entry2 (8) = 24 bytes
    #   0x30: dir3 (16) + entry3 (8) = 24 bytes
    #   0x48: data_entry (16) -> total header = 0x58 (88 bytes)
    #   0x58: manifest bytes (padded to 4-byte boundary)
    dir1 = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 24, 0x80000000 | 0x18)
    dir2 = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1, 0x80000000 | 0x30)
    dir3 = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 0x0409, 0x48)
    # DataRVA at offset 0x48 will be relocated by IMAGE_REL_AMD64_ADDR32NB (type 3) to symbol .rsrc + 0x58
    data_entry = struct.pack("<IIII", 0x58, len(manifest), 0, 0)
    rsrc_data = dir1 + dir2 + dir3 + data_entry + manifest
    while len(rsrc_data) % 4 != 0:
        rsrc_data += b"\x00"

    # COFF Header (20 bytes) + 1 Section Header (40 bytes) = 60 bytes
    # Raw data starts at offset 60 (0x3C)
    raw_ptr = 60
    reloc_ptr = raw_ptr + len(rsrc_data)
    # 1 relocation (10 bytes): VirtualAddress=0x48, SymbolTableIndex=0, Type=3 (IMAGE_REL_AMD64_ADDR32NB)
    reloc = struct.pack("<IIH", 0x48, 0, 3)
    symtab_ptr = reloc_ptr + len(reloc)

    # 1 Symbol (18 bytes): Name=".rsrc\0\0\0", Value=0, SectionNumber=1, Type=0, StorageClass=3 (STATIC), Aux=0
    sym = struct.pack("<8sIhHBB", b".rsrc\x00\x00\x00", 0, 1, 0, 3, 0)
    # String table (4 bytes: size=4)
    strtab = struct.pack("<I", 4)

    # IMAGE_FILE_HEADER: Machine=0x8664 (AMD64), NumberOfSections=1, TimeDateStamp=0,
    # PointerToSymbolTable=symtab_ptr, NumberOfSymbols=1, SizeOfOptionalHeader=0, Characteristics=0
    coff_hdr = struct.pack("<HHIIIHH", 0x8664, 1, 0, symtab_ptr, 1, 0, 0)

    # IMAGE_SECTION_HEADER (.rsrc):
    # Characteristics: CNT_INITIALIZED_DATA (0x40) | MEM_READ (0x40000000) = 0x40000040
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        0,
        0,
        len(rsrc_data),
        raw_ptr,
        reloc_ptr,
        0,
        1,
        0,
        0x40000040,
    )
    return coff_hdr + sec_hdr + rsrc_data + reloc + sym + strtab


if __name__ == "__main__":
    out_path = sys.argv[1] if len(sys.argv) > 1 else "cmd/installer/rsrc_windows_amd64.syso"
    blob = build_rsrc_coff_amd64(MANIFEST_XML)
    with open(out_path, "wb") as f:
        f.write(blob)
    print(f"Generated {out_path} ({len(blob)} bytes, AMD64 RT_MANIFEST requireAdministrator + ComCtl32 v6)")
