#!/usr/bin/env python3
"""S396 R396 Audit - independent bounded Python passes over ra2bench/gamemd.exe.
Single-run, read-only. Writes only _r396/audit/result.json, evidence.txt, SUMMARY_AUDIT.md.
"""
import hashlib, json, os, sys, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

TURN_START = int(sys.argv[1]) if len(sys.argv) > 1 else 0
TURN_COUNT = (int(time.time()) - TURN_START)  # wall seconds; harness turn count supplied externally if needed
BIN = "ra2bench/gamemd.exe"
OUT = "lead/next_re_20261117_r14/_r396/audit"

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SECTIONS = {
    ".text": {"VA": 0x401000, "raw": 0x1000, "rsize": 0x3e0000},
    ".data": {"VA": 0x812000, "raw": 0x412000, "rsize": 0x6c000},
}

md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

evidence = []
def ev(s=""):
    evidence.append(str(s))

def va_to_off(pe, va):
    for s in pe.sections:
        va_s = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if va_s <= va < va_s + s.Misc_VirtualSize:
            off = s.PointerToRawData + (va - va_s)
            return off, s
    return None, None

def dump_bytes(data, off, n=32):
    return data[off:off+n]

def fmt_bytes(b):
    return " ".join(f"{x:02x}" for x in b)

def detail_decode(md, data, va, off, nbytes):
    """Decode exactly nbytes from given VA/offset, detail=True."""
    out = []
    for ins in md.disasm(data[off:off+nbytes], va):
        out.append({"addr": f"0x{ins.address:x}", "bytes": ins.bytes.hex(),
                    "mnem": ins.mnemonic, "ops": ins.op_str})
    return out

def find_e8_targets(data, off, va, nbytes):
    """Return list of (call_va, target_va, disp_bytes) for E8 rel32 in window."""
    res = []
    win = data[off:off+nbytes]
    md = md_lite
    for ins in md.disasm(win, va):
        if ins.mnemonic == "call" and ins.bytes[0] == 0xe8:
            disp = int.from_bytes(ins.bytes[1:5], "little", signed=True)
            tgt = ins.address + 5 + disp
            res.append({"call_va": f"0x{ins.address:x}", "target_va": f"0x{tgt & 0xffffffff:x}",
                        "disp_bytes": ins.bytes[1:5].hex(), "raw": ins.bytes.hex()})
    return res

# ---------------------------------------------------------------------------
# Load binary
# ---------------------------------------------------------------------------
with open(BIN, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
ev(f"=== A1: FILE HASH AND SECTION MAPPING ===")
ev(f"file={BIN} size={len(data)}")
ev(f"SHA256={sha}")
ev(f"SHA256_match={sha == EXPECTED_SHA}")

pe = pefile.PE(BIN, fast_load=False)
ib = pe.OPTIONAL_HEADER.ImageBase
ev(f"ImageBase=0x{ib:x} match={ib == 0x400000}")
sections = {}
for s in pe.sections:
    name = s.Name.decode("utf-8", "replace").rstrip("\x00")
    va_s = ib + s.VirtualAddress
    sections[name] = {"VA": f"0x{va_s:x}", "raw": f"0x{s.PointerToRawData:x}",
                      "rsize": f"0x{s.SizeOfRawData:x}", "vsize": f"0x{s.Misc_VirtualSize:x}"}
    ev(f"section {name:8s} VA=0x{va_s:x} raw=0x{s.PointerToRawData:x} "
       f"rsize=0x{s.SizeOfRawData:x} vsize=0x{s.Misc_VirtualSize:x}")
sec_match = True
for name, exp in EXPECTED_SECTIONS.items():
    if name not in sections:
        sec_match = False
        continue
    if (sections[name]["VA"] != f"0x{exp['VA']:x}" or
        sections[name]["raw"] != f"0x{exp['raw']:x}" or
        sections[name]["rsize"] != f"0x{exp['rsize']:x}"):
        sec_match = False
ev(f"sections_match_precheck={sec_match}")

# Round-trip VA->off->VA for all probed addresses
PROBES = [0x7d06e8, 0x7d06be, 0x7c9430, 0x7c9442,
          0x7c9461, 0x7d1063, 0x7d33df,
          0x7cd9f5, 0x7cda56, 0x7e11e8, 0x7d06e0, 0x7d06c0,
          0x87c2a8, 0xdeadbeef]
rt = []
for va in PROBES:
    off, s = va_to_off(pe, va)
    if off is None:
        rt.append({"va": f"0x{va:x}", "off": None, "roundtrip": False, "section": None})
        ev(f"roundtrip VA=0x{va:x} -> NO SECTION (expected for unmapped)")
    else:
        va_back = ib + s.VirtualAddress + (off - s.PointerToRawData)
        ok = (va_back == va)
        nm = s.Name.decode("utf-8","replace").rstrip("\x00")
        rt.append({"va": f"0x{va:x}", "off": f"0x{off:x}", "roundtrip": ok, "section": nm})
        ev(f"roundtrip VA=0x{va:x} -> off=0x{off:x} -> VA=0x{va_back:x} section={nm} ok={ok}")

# ---------------------------------------------------------------------------
# A2/A3: bounded windows with detail decode
# ---------------------------------------------------------------------------
ev("")
ev("=== A2/A3: BOUNDED WINDOWS (detail=True) ===")
WINDOWS = {
    0x7d06e8: 32,   # thunk
    0x7d06be: 32,   # setter (also B1)
    0x7c9430: 96,   # wrapper start
    0x7c9442: 32,   # cmp site
    0x7c9461: 16,   # caller 1
    0x7d1063: 16,   # caller 2
    0x7d33df: 16,   # caller 3
    0x7cd9f5: 64,   # helper 1
    0x7cda56: 32,   # helper 2
}
windows = {}
for va, n in WINDOWS.items():
    off, s = va_to_off(pe, va)
    raw = dump_bytes(data, off, n)
    dec = detail_decode(md_detail, data, va, off, n)
    windows[f"0x{va:x}"] = {"bytes": fmt_bytes(raw), "hex": raw.hex(), "decode": dec}
    ev(f"\n--- VA 0x{va:x} off=0x{off:x} bytes({n}): {fmt_bytes(raw)}")
    for d in dec:
        ev(f"  {d['addr']}: {d['bytes']:20s} {d['mnem']:8s} {d['ops']}")

# Precheck byte-string assertions
PB = {
    0x7d06e8: "a1c882b70085c0740fff742404ffd0",
    0x7d06be: "566a09e82fd3ffff8b44240c8b35c882b7006a09a3c882b700e87ad3ffff598bc6595ec3",
    0x7c9442: "837c2404e0",
    0x7c9461: "e882720000",
    0x7d1063: "e880f6ffff",
    0x7d33df: "e804d3ffff",
    0x7cda56: "558bec8b4508ff3485a8c28700ff15ec117e005dc3",
}
ev("")
ev("=== PRECHECK BYTE STRINGS ===")
prechecks = {}
for va, expected in PB.items():
    off, _ = va_to_off(pe, va)
    actual = dump_bytes(data, off, len(expected)//2).hex()
    ok = (actual == expected)
    prechecks[f"0x{va:x}"] = {"expected": expected, "actual": actual, "match": ok}
    ev(f"VA 0x{va:x}: expected={expected} actual={actual} match={ok}")

# A3: E8 displacement resolution at three callers
ev("")
ev("=== A3: E8 DISPLACEMENT RESOLUTION ===")
callers = [0x7c9461, 0x7d1063, 0x7d33df]
a3 = {}
for va in callers:
    off, _ = va_to_off(pe, va)
    # decode exactly 5 bytes at the call site
    raw5 = dump_bytes(data, off, 5)
    assert raw5[0] == 0xe8, f"not E8 at 0x{va:x}: {raw5.hex()}"
    disp = int.from_bytes(raw5[1:5], "little", signed=True)
    tgt = va + 5 + disp
    entry = {"site": f"0x{va:x}", "bytes": raw5.hex(), "disp": f"0x{disp & 0xffffffff:x}",
             "target": f"0x{tgt & 0xffffffff:x}", "target_is_thunk": (tgt == 0x7d06e8)}
    a3[f"0x{va:x}"] = entry
    ev(f"site=0x{va:x} bytes={raw5.hex()} disp=0x{disp & 0xffffffff:x} "
       f"target=0x{tgt & 0xffffffff:x} is_thunk={tgt == 0x7d06e8}")
all_resolve = all(v["target_is_thunk"] for v in a3.values())
ev(f"all_three_resolve_to_0x7d06e8={all_resolve}")

# cmp vs call at 0x7c9442
off42, _ = va_to_off(pe, 0x7c9442)
b42 = dump_bytes(data, off42, 5)
cmp_ok = (b42[0] == 0x83 and b42[1] == 0x7c and b42[2] == 0x24 and b42[3] == 0x04 and b42[4] == 0xe0)
ev(f"0x7c9442 bytes={b42.hex()} is_cmp_esp4_neg20={cmp_ok} is_call={b42[0]==0xe8}")

# A2/A4: walk backward 20 instructions before each call, list stack writes
ev("")
ev("=== A4: ARGUMENT SETUP BEFORE EACH CALL ===")
# Decode a window ending at each call: start 96 bytes before, decode forward.
def backward_window(va_call, nbefore=96, nafter=8):
    off, _ = va_to_off(pe, va_call)
    start_off = off - nbefore
    start_va = va_call - nbefore
    raw = data[start_off:off+nafter]
    insns = list(md_detail.disasm(raw, start_va))
    # keep those whose address < va_call (and the call itself)
    return [i for i in insns if i.address <= va_call + nafter]

argset = {}
for va in callers:
    insns = backward_window(va, 96, 8)
    pre = []
    call_ins = None
    for ins in insns:
        if ins.address < va:
            ops = ins.op_str
            # collect push/mov involving esp-relative or immediate
            if ins.mnemonic in ("push", "mov", "lea", "xor", "add", "sub"):
                pre.append({"addr": f"0x{ins.address:x}", "bytes": ins.bytes.hex(),
                            "mnem": ins.mnemonic, "ops": ops})
        elif ins.address == va:
            call_ins = {"addr": f"0x{ins.address:x}", "bytes": ins.bytes.hex(),
                        "mnem": ins.mnemonic, "ops": ins.op_str}
    argset[f"0x{va:x}"] = {"pre": pre, "call": call_ins}
    ev(f"\n--- call site 0x{va:x}: preceding writes (last 20):")
    for p in pre[-20:]:
        ev(f"  {p['addr']}: {p['bytes']:20s} {p['mnem']:6s} {p['ops']}")
    if call_ins:
        ev(f"  CALL {call_ins['addr']}: {call_ins['bytes']:20s} {call_ins['mnem']:6s} {call_ins['ops']}")

# A4: identify exact push/mov immediately before each call
ev("")
ev("=== A4 SUMMARY: immediate-before-call argument instructions ===")
imm_before = {}
for va in callers:
    off, _ = va_to_off(pe, va)
    # decode 24 bytes ending exactly at call, take last 2-3 instructions before
    start_off = off - 24
    raw = data[start_off:off]
    insns = list(md_detail.disasm(raw, va - 24))
    last = insns[-3:] if len(insns) >= 3 else insns
    imm_before[f"0x{va:x}"] = [{"addr": f"0x{i.address:x}", "bytes": i.bytes.hex(),
                                 "mnem": i.mnemonic, "ops": i.op_str} for i in last]
    ev(f"0x{va:x}: " + " | ".join(f"{i.mnemonic} {i.op_str} [{i.bytes.hex()}]" for i in last))

# ---------------------------------------------------------------------------
# B1: setter E8 targets and a3 write position
# ---------------------------------------------------------------------------
ev("")
ev("=== B1: SETTER E8 TARGETS AND a3 WRITE ===")
soff, _ = va_to_off(pe, 0x7d06be)
setter_raw = dump_bytes(data, soff, 32)
setter_insns = list(md_detail.disasm(setter_raw, 0x7d06be))
b1 = {"e8_targets": [], "a3_write": None, "a3_addr": None}
call_vas = []
for ins in setter_insns:
    if ins.mnemonic == "call" and ins.bytes[0] == 0xe8:
        disp = int.from_bytes(ins.bytes[1:5], "little", signed=True)
        tgt = ins.address + 5 + disp
        entry = {"call_addr": f"0x{ins.address:x}", "bytes": ins.bytes.hex(),
                 "disp": ins.bytes[1:5].hex(), "target": f"0x{tgt & 0xffffffff:x}"}
        b1["e8_targets"].append(entry)
        call_vas.append((ins.address, tgt))
        ev(f"call at 0x{ins.address:x} bytes={ins.bytes.hex()} disp={ins.bytes[1:5].hex()} -> 0x{tgt & 0xffffffff:x}")
    if ins.mnemonic == "mov" and ins.bytes[0] == 0xa3:
        b1["a3_write"] = ins.bytes.hex()
        b1["a3_addr"] = f"0x{ins.address:x}"
        ev(f"a3 write at 0x{ins.address:x} bytes={ins.bytes.hex()} ops={ins.op_str}")
# bracketing check
if len(call_vas) == 2 and b1["a3_addr"]:
    c1, c2 = sorted([call_vas[0][0], call_vas[1][0]])
    aw = int(b1["a3_addr"], 16)
    bracketed = (c1 < aw < c2)
    ev(f"a3_addr=0x{aw:x} between calls 0x{c1:x} and 0x{c2:x}? {bracketed}")
    b1["bracketed"] = bracketed
e8_ok = (len(b1["e8_targets"]) == 2 and
         b1["e8_targets"][0]["target"] == "0x7cd9f5" and
         b1["e8_targets"][1]["target"] == "0x7cda56")
ev(f"e8_targets_match_precheck={e8_ok}")

# ---------------------------------------------------------------------------
# B2: decode helpers 0x7cd9f5 and 0x7cda56
# ---------------------------------------------------------------------------
ev("")
ev("=== B2: HELPER DECODE ===")
helpers = {}
for va in [0x7cd9f5, 0x7cda56]:
    off, _ = va_to_off(pe, va)
    raw = dump_bytes(data, off, 64)
    dec = detail_decode(md_detail, data, va, off, 64)
    helpers[f"0x{va:x}"] = {"bytes": fmt_bytes(raw), "decode": dec}
    ev(f"\n--- helper 0x{va:x} bytes: {fmt_bytes(raw)}")
    for d in dec:
        ev(f"  {d['addr']}: {d['bytes']:20s} {d['mnem']:8s} {d['ops']}")
# verify indexed displacement a8 c2 87 00 in 0x7cda56
off56, _ = va_to_off(pe, 0x7cda56)
raw56 = dump_bytes(data, off56, 32)
idx_ok = "a8c28700" in raw56.hex()
ev(f"\n0x7cda56 contains a8c28700 displacement: {idx_ok}")

# ---------------------------------------------------------------------------
# B3: pefile import directory, IAT 0x7e11e8
# ---------------------------------------------------------------------------
ev("")
ev("=== B3: IMPORT DIRECTORY / IAT 0x7e11e8 ===")
iat_map = {}  # iat_va -> (dll, name)
import_count = 0
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("utf-8", "replace")
    for imp in entry.imports:
        import_count += 1
        if imp.address is not None:
            iat_map[imp.address] = (dll, imp.name.decode("utf-8","replace") if imp.name else f"ord:{imp.ordinal}")
            if imp.address == 0x7e11e8:
                ev(f"FOUND IAT 0x7e11e8 -> {dll}!{imp.name.decode('utf-8','replace') if imp.name else 'ordinal'}")
ev(f"total_imports={import_count}")
iat_hit = iat_map.get(0x7e11e8)
ev(f"IAT_0x7e11e8_entry={iat_hit}")
# helper 0x7cda56 ff15 ec117e00 targets 0x7e11e8?
ff15_ok = ("ff15ec117e00" in raw56.hex())
ev(f"0x7cda56 contains ff15ec117e00 (->0x7e11e8): {ff15_ok}")

# ---------------------------------------------------------------------------
# B4: 64KB-chunk disasm_lite scan of .text, count operands with 0x87c2a8
# ---------------------------------------------------------------------------
ev("")
ev("=== B4: 64KB-CHUNK disasm_lite SCAN OF .text ===")
text = None
for s in pe.sections:
    nm = s.Name.decode("utf-8","replace").rstrip("\x00")
    if nm == ".text":
        text = s
        break
tva = ib + text.VirtualAddress
traw = text.PointerToRawData
tsize = text.SizeOfRawData
CHUNK = 64 * 1024
hits = []
total_insns = 0
for cstart in range(0, tsize, CHUNK):
    cend = min(cstart + CHUNK, tsize)
    cbuf = data[traw+cstart:traw+cend]
    cva = tva + cstart
    for ins in md_lite.disasm(cbuf, cva):
        total_insns += 1
        ops = ins.op_str
        if "0x87c2a8" in ops.lower() or "87c2a8" in ins.bytes.hex():
            hits.append({"addr": f"0x{ins.address:x}", "bytes": ins.bytes.hex(),
                         "mnem": ins.mnemonic, "ops": ops})
ev(f".text VA=0x{tva:x} raw=0x{traw:x} size=0x{tsize:x} chunk={CHUNK}")
ev(f"total_instructions_scanned={total_insns}")
ev(f"hits_0x87c2a8_count={len(hits)}")
for h in hits[:20]:
    ev(f"  HIT {h['addr']}: {h['bytes']:20s} {h['mnem']:6s} {h['ops']}")
# supplementary: raw byte-pattern census (disasm_lite linear sweep desyncs on data
# embedded in .text; count literal little-endian displacement bytes instead).
pat = bytes.fromhex("a8c28700")
byte_hits = []
pos = 0
while True:
    idx = data[traw:traw+tsize].find(pat, pos)
    if idx < 0:
        break
    byte_hits.append(f"0x{tva+idx:x}")
    pos = idx + 1
ev(f"[supplement] raw-byte-pattern a8c28700 in .text: count={len(byte_hits)} first20={byte_hits[:20]}")

# ---------------------------------------------------------------------------
# Negative controls
# ---------------------------------------------------------------------------
ev("")
ev("=== NEGATIVE CONTROLS ===")
# 0x7d06e0 must decode differently from setter at 0x7d06be
o80, _ = va_to_off(pe, 0x7d06e0)
b80 = dump_bytes(data, o80, 32)
neg_decode_diff = (b80.hex() != setter_raw.hex())
ev(f"0x7d06e0 bytes={b80.hex()} differs_from_setter={neg_decode_diff}")
# 0x7d06c0 differs from 0x7d06be
oc0, _ = va_to_off(pe, 0x7d06c0)
bc0 = dump_bytes(data, oc0, 32)
neg_c0_diff = (bc0.hex() != setter_raw.hex())
ev(f"0x7d06c0 bytes={bc0.hex()} differs_from_setter={neg_c0_diff}")
# 0xdeadbeef unmapped
o_dead, s_dead = va_to_off(pe, 0xdeadbeef)
ev(f"0xdeadbeef mapped={o_dead is not None} (expected False)")
# fabricated symbol in symbols.json
sym_hits = {}
symfile = "out/reverse/symbols.json"
if os.path.exists(symfile):
    with open(symfile, "r", errors="replace") as f:
        symtext = f.read()
    for tok in ["7d06e8", "7c9430", "7c9442", "b782c8", "ZZZ_NO_SUCH_396_A"]:
        cnt = symtext.count(tok)
        sym_hits[tok] = cnt
        ev(f"symbols.json token {tok}: count={cnt}")
else:
    ev(f"symbols.json NOT FOUND at {symfile}")
# fabricated import
neg_import = "ZZZ_NO_SUCH_396_B" in iat_map or any(v[1]=="ZZZ_NO_SUCH_396_B" for v in iat_map.values())
ev(f"fabricated import ZZZ_NO_SUCH_396_B present={neg_import} (expected False)")

# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------
ev("")
ev("=== VERDICTS ===")
# Card A: argument setup identical?
# compare the immediate-before instructions across three sites
sig = {}
for va, lst in imm_before.items():
    sig[va] = "|".join(f"{x['mnem']}:{x['ops']}" for x in lst)
identical = len(set(sig.values())) == 1
ev(f"A4 argument_setup_identical_across_three={identical}")
ev(f"  signatures: {json.dumps(sig)}")

turn_count = TURN_COUNT
result = {
    "card": "S396-R396-AUDIT",
    "turn_count": turn_count,
    "turn_start_unix": TURN_START,
    "binary": BIN,
    "sha256": sha,
    "sha256_match": sha == EXPECTED_SHA,
    "imagebase": f"0x{ib:x}",
    "sections": sections,
    "sections_match": sec_match,
    "roundtrip": rt,
    "A": {
        "windows": windows,
        "prechecks": prechecks,
        "e8_resolution": a3,
        "all_three_resolve_to_thunk": all_resolve,
        "cmp_at_0x7c9442": cmp_ok,
        "argument_setup": argset,
        "immediate_before": imm_before,
        "argument_setup_identical": identical,
    },
    "B": {
        "setter_e8": b1,
        "e8_targets_match": e8_ok,
        "helpers": helpers,
        "indexed_disp_a8c28700": idx_ok,
        "iat_0x7e11e8": iat_hit,
        "import_count": import_count,
        "ff15_targets_iat": ff15_ok,
        "scan": {"total_insns": total_insns, "hits_count": len(hits), "first20": hits[:20],
                 "raw_byte_pattern_count": len(byte_hits), "raw_byte_pattern_first20": byte_hits[:20]},
    },
    "negative_controls": {
        "decode_diff_0x7d06e0": neg_decode_diff,
        "decode_diff_0x7d06c0": neg_c0_diff,
        "deadbeef_unmapped": o_dead is None,
        "fabricated_symbol_hits": sym_hits.get("ZZZ_NO_SUCH_396_A", -1),
        "fabricated_import_present": neg_import,
    },
    "symbols": sym_hits,
}

with open(f"{OUT}/result.json", "w") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
with open(f"{OUT}/evidence.txt", "w") as f:
    f.write("\n".join(evidence) + "\n")
print(f"WROTE {OUT}/result.json ({len(json.dumps(result))} bytes)")
print(f"WROTE {OUT}/evidence.txt ({len(evidence)} lines)")
print(f"TURN_COUNT={turn_count}")
print(f"SHA_MATCH={sha == EXPECTED_SHA} ALL_E8={all_resolve} CMP={cmp_ok} "
      f"E8_B={e8_ok} IAT={iat_hit} HITS={len(hits)} IDENTICAL={identical}")
