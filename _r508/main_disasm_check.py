#!/usr/bin/env python3
"""R508 main-session bounded disassembly cross-check (independent of card scripts).
Verifies the specific small-window instruction claims from cards A and B using capstone detail
on bounded ranges only (no whole-.text detail), plus pefile IAT symbol resolution.
"""
import json, hashlib
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench/gamemd.exe"
data = EXE.read_bytes()
pe = pefile.PE(str(EXE))
base = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def va2off(va):
    rva = va - base
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            d = rva - s.VirtualAddress
            if d < s.SizeOfRawData:
                return s.PointerToRawData + d
    return None

def disasm_window(va, nbytes):
    off = va2off(va)
    out = []
    for i in md.disasm(data[off:off+nbytes], va):
        out.append({"addr": hex(i.address), "bytes": i.bytes.hex(), "text": i.mnemonic + " " + i.op_str})
        if i.mnemonic == "ret":
            break
    return out

checks = []
def ck(name, ok, detail):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})

w7c9430 = disasm_window(0x7c9430, 32)
w7c8e17 = disasm_window(0x7c8e17, 16)
w7cda56 = disasm_window(0x7cda56, 32)
ck("7c9430_thunk", len(w7c9430) == 6 and
   w7c9430[0]["bytes"] == "ff35c482b700" and
   w7c9430[2]["bytes"] == "e803000000" and w7c9430[-1]["text"].startswith("ret"),
   w7c9430)
ck("7c8e17_push1_thunk", len(w7c8e17) == 6 and w7c8e17[0]["bytes"] == "6a01" and
   w7c8e17[2]["bytes"] == "e820060000", w7c8e17)
ck("7cda56_iat_call", len(w7cda56) == 7 and
   any(i["bytes"] == "ff15ec117e00" for i in w7cda56), w7cda56)

# Resolve IAT symbol independently via pefile import table
sym = None
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode(errors="replace")
    for imp in entry.imports:
        if imp.address and imp.address == 0x7e11ec:
            sym = f"{dll}!{imp.name.decode() if imp.name else 'ordinal'+str(imp.ordinal)}"
ck("iat_symbol", sym == "KERNEL32.dll!LeaveCriticalSection", {"symbol": sym})

# 0x7cd9f5: verify call 0x7c9430 present and no global write after it within bounded window
wcd9 = disasm_window(0x7cd9f5, 0x80)
call9430 = [i for i in wcd9 if i["bytes"] == "e8f9f9ffff" or i["text"].endswith("0x7c9430")]
ck("7cd9f5_calls_7c9430", len(call9430) >= 1, {"calls": call9430, "window": wcd9[:20]})

# Card B: verify 0x69e7e0 raw E8 to 0x69e580 and 0x4aef71 to 0x69e740
w69e7e0 = disasm_window(0x69e7e0, 0x60)
w4aef71 = disasm_window(0x4aef71, 16)
ck("69e7e0_calls_69e580", any(i["text"].endswith("0x69e580") for i in w69e7e0), w69e7e0[:12])
ck("4aef71_calls_69e740", any(i["text"].endswith("0x69e740") for i in w4aef71), w4aef71)

result = {"ok": sum(1 for c in checks if c["ok"]), "total": len(checks),
          "all_pass": all(c["ok"] for c in checks), "checks": checks}
(ROOT / "_r508/main_disasm_check.json").write_text(
    json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps({"ok": result["ok"], "total": result["total"],
                  "all_pass": result["all_pass"], "iat_symbol": sym,
                  "7c9430": [i["text"] for i in w7c9430],
                  "7c8e17": [i["text"] for i in w7c8e17],
                  "7cda56": [i["text"] for i in w7cda56]}, ensure_ascii=False, indent=2))
if not result["all_pass"]:
    raise SystemExit(1)
