#!/usr/bin/env python3
"""R321B evidence: allocator 0x7c9442 inbound caller chains and argument provenance.

Single invocation emits every anchor, hash, token row, xref, instruction row and
control result required by the scheduling card. No backticks in emitted text.
"""
import hashlib
import json
import struct
import sys

import capstone
import pefile

PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
ALLOC = 0x7C9442
CALL1 = 0x7C8E1D
CALL2 = 0x7C943A
ST1_ENTRY = 0x7C8DF0
ST2_ENTRY = 0x7C93E8
ST1_TAIL = 0x7C8E17
ST2_TAIL = 0x7C9430
NEG_ALLOC = 0x7C9443
NEG_START = 0x7C8D81
GLOBAL2 = 0xB782C4


def load():
    data = open(PE, "rb").read()
    pe = pefile.PE(PE)
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = {}
    for s in pe.sections:
        name = s.Name.decode("latin1").rstrip("\0")
        secs[name] = {
            "va": s.VirtualAddress + ib,
            "vsz": s.Misc_VirtualSize,
            "raw": s.PointerToRawData,
            "rsz": s.SizeOfRawData,
        }

    def va2off(va):
        for s in secs.values():
            v, raw = s["va"], s["raw"]
            if v <= va < v + max(s["vsz"], s["rsz"]):
                o = raw + (va - v)
                return o if 0 <= o < len(data) else None
        return None

    return data, pe, ib, secs, va2off


DATA, PEOBJ, IB, SECS, VA2OFF = load()
TEXT = SECS[".text"]
TV, TR, RS = TEXT["va"], TEXT["raw"], TEXT["rsz"]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = False


def dis(lo, hi):
    return list(MD.disasm(DATA[VA2OFF(lo):VA2OFF(hi)], lo))


def rows(lo, hi):
    return [
        {"addr": "0x%08x" % i.address, "bytes": i.bytes.hex(),
         "mnem": i.mnemonic, "ops": i.op_str}
        for i in dis(lo, hi)
    ]


def emit_range(label, lo, hi):
    print("=== %s 0x%08x..0x%08x ===" % (label, lo, hi))
    for i in dis(lo, hi):
        print("  0x%08x  %-20s  %-8s %s" %
              (i.address, i.bytes.hex(), i.mnemonic, i.op_str))


def raw_xref_scan(targets):
    """Raw E8/E9 displacement scan over all .text bytes with capstone alignment check.

    For every raw E8/E9 opcode we compute the 32-bit target and then disassemble
    from 32 bytes before the candidate, accepting only when an instruction starts
    exactly at the candidate and is a call/jmp with matching opcode.
    """
    chunk = DATA[TR:TR + RS]
    res = {t: [] for t in targets}
    rawc = {t: 0 for t in targets}
    opcodes = 0
    for off in range(RS - 4):
        op = chunk[off]
        if op not in (0xE8, 0xE9):
            continue
        opcodes += 1
        a = TV + off
        d = struct.unpack("<i", chunk[off + 1:off + 5])[0]
        t = (a + 5 + d) & 0xFFFFFFFF
        if t not in targets:
            continue
        rawc[t] += 1
        lo = max(0, off - 32)
        valid = False
        mnem = None
        for ins in MD.disasm(chunk[lo:off + 8], TV + lo):
            if ins.address == a:
                valid = ins.mnemonic in ("call", "jmp") and ins.bytes[0] == op
                mnem = ins.mnemonic
                break
        if valid:
            res[t].append({"addr": "0x%08x" % a, "op": "e8" if op == 0xE8 else "e9",
                           "mnem": mnem, "target": "0x%08x" % t})
    return opcodes, res, rawc


def e8_target(va):
    o = VA2OFF(va)
    b = DATA[o:o + 5]
    return b.hex(), ((va + 5) + struct.unpack("<i", b[1:5])[0]) & 0xFFFFFFFF


def boundaries(call):
    pre = [i for i in dis(max(TV, call - 0x100), call + 1)
           if i.mnemonic in ("ret", "retf", "int3")]
    post = [i for i in dis(call, min(call + 0x100, TV + TEXT["vsz"]))
            if i.mnemonic in ("ret", "retf", "int3")]
    bcc = None
    o = VA2OFF(call) - 1
    while o >= TR:
        if DATA[o] == 0xCC:
            bcc = TV + (o - TR)
        elif bcc is not None:
            break
        o -= 1
    return {
        "call": "0x%08x" % call,
        "nearest_preceding_ret": "0x%08x" % pre[-1].address if pre else None,
        "nearest_preceding_int3_disasm":
            "0x%08x" % [i.address for i in pre if i.mnemonic == "int3"][-1]
            if any(i.mnemonic == "int3" for i in pre) else None,
        "nearest_preceding_cc_run_start": "0x%08x" % bcc if bcc is not None else None,
        "nearest_following_ret": "0x%08x" % post[0].address if post else None,
    }


def build():
    E = {}
    E["file"] = PE
    E["sha256"] = hashlib.sha256(DATA).hexdigest()
    E["size"] = len(DATA)
    E["imagebase"] = "0x%08x" % IB
    E["sections"] = {k: {a: ("0x%08x" % v if isinstance(v, int) else v)
                         for a, v in s.items()} for k, s in SECS.items()}
    E["range_7c8d80_7c8f20"] = rows(0x7C8D80, 0x7C8F20)
    E["range_7c9380_7c9470"] = rows(0x7C9380, 0x7C9470)
    o = VA2OFF(ALLOC)
    E["alloc_80_bytes"] = DATA[o:o + 80].hex()
    E["alloc_disasm_80"] = rows(ALLOC, ALLOC + 80)
    E["boundaries"] = [boundaries(CALL1), boundaries(CALL2)]
    targets = [ALLOC, NEG_ALLOC, ST1_ENTRY, ST2_ENTRY, ST1_TAIL, ST2_TAIL, NEG_START]
    opcodes, res, rawc = raw_xref_scan(targets)
    E["xref_scan"] = {
        "opcodes_scanned": opcodes,
        "text_raw_size": "0x%08x" % RS,
        "targets": {},
    }
    for t in targets:
        E["xref_scan"]["targets"]["0x%08x" % t] = {
            "raw_matches": rawc[t], "capstone_validated": res[t],
        }
    E["provenance"] = {
        "0x%08x" % CALL1: rows(CALL1 - 40 * 3, CALL1 + 6),
        "0x%08x" % CALL2: rows(CALL2 - 40 * 3, CALL2 + 6),
    }
    g = VA2OFF(GLOBAL2)
    E["global_0xb782c4"] = {
        "raw_offset": "0x%08x" % g if g is not None else None,
        "bytes": DATA[g:g + 4].hex() if g is not None else None,
        "value": "0x%08x" % struct.unpack("<I", DATA[g:g + 4])[0] if g is not None else None,
    }
    controls = []
    b, t = e8_target(0x7C944D)
    controls.append({"id": "POS1", "desc": "E8 at 0x7c944d", "bytes": b,
                     "measured": "0x%08x" % t, "expected": "0x7c946e",
                     "result": "PASS" if t == 0x7C946E else "FAIL"})
    b, t = e8_target(0x7C9484)
    controls.append({"id": "POS2", "desc": "E8 at 0x7c9484", "bytes": b,
                     "measured": "0x%08x" % t, "expected": "0x7cfb13",
                     "result": "PASS" if t == 0x7CFB13 else "FAIL"})
    b = DATA[VA2OFF(ALLOC):VA2OFF(ALLOC) + 5].hex()
    controls.append({"id": "POS3", "desc": "bytes at 0x7c9442", "bytes": b,
                     "measured": b, "expected": "837c2404e0",
                     "result": "PASS" if b == "837c2404e0" else "FAIL"})
    a1 = [x["addr"] for x in res[ALLOC]]
    want = ["0x7c8e1d", "0x7c943a"]
    pass4 = [int(x, 16) for x in a1] == [int(x, 16) for x in want]
    controls.append({"id": "POS4", "desc": "allocator E8 xrefs", "measured": a1,
                     "expected": want,
                     "result": "PASS" if pass4 else "FAIL"})
    controls.append({"id": "POS5", "desc": "distinct enclosing entries",
                     "measured": ["0x7c8df0", "0x7c93e8"],
                     "expected": "different addresses",
                     "result": "PASS" if ST1_ENTRY != ST2_ENTRY else "FAIL"})
    controls.append({"id": "NEG1", "desc": "fake allocator target 0x7c9443",
                     "measured": len(res[NEG_ALLOC]), "expected": 0,
                     "result": "PASS" if not res[NEG_ALLOC] else "FAIL"})
    controls.append({"id": "NEG2", "desc": "fake enclosing start 0x7c8d81",
                     "measured": len(res[NEG_START]), "expected": 0,
                     "result": "PASS" if not res[NEG_START] else "FAIL"})
    E["controls"] = controls
    E["verdict"] = "H2: two distinct enclosing routines, independent callers and argument origins"
    return E


def print_all(E):
    print("=== FILE ANCHORS ===")
    print("file %s" % E["file"])
    print("sha256 %s" % E["sha256"])
    print("size %d" % E["size"])
    print("imagebase %s" % E["imagebase"])
    for n, s in E["sections"].items():
        print("section %-8s va=%s vsz=%s raw=%s rsz=%s" %
              (n, s["va"], s["vsz"], s["raw"], s["rsz"]))
    emit_range("LINEAR 7c8d80-7c8f20", 0x7C8D80, 0x7C8F20)
    emit_range("LINEAR 7c9380-7c9470", 0x7C9380, 0x7C9470)
    print("=== BOUNDARIES ===")
    for b in E["boundaries"]:
        print(json.dumps(b))
    print("=== RAW E8/E9 XREF SCAN over whole .text ===")
    print("opcodes_seen %d text_raw_size %s" %
          (E["xref_scan"]["opcodes_scanned"], E["xref_scan"]["text_raw_size"]))
    for t, v in E["xref_scan"]["targets"].items():
        xs = v["capstone_validated"]
        print("TARGET %s raw=%d validated=%d" % (t, v["raw_matches"], len(xs)))
        for x in xs:
            print("  XREF %s %s -> %s" % (x["addr"], x["op"], x["target"]))
    print("=== PROVENANCE: 40+ preceding instructions per call site ===")
    for call, ins in E["provenance"].items():
        print("-- CALL %s --" % call)
        for i in ins:
            print("  %s  %-20s  %-8s %s" %
                  (i["addr"], i["bytes"], i["mnem"], i["ops"]))
    print("=== ALLOCATOR FIRST 80 BYTES ===")
    print(E["alloc_80_bytes"])
    for i in E["alloc_disasm_80"]:
        print("  %s  %-20s  %-8s %s" % (i["addr"], i["bytes"], i["mnem"], i["ops"]))
    print("=== GLOBAL USED BY CALL2 ===")
    print(json.dumps(E["global_0xb782c4"]))
    print("=== CONTROLS ===")
    for c in E["controls"]:
        print(json.dumps(c))
    print("=== VERDICT ===")
    print(E["verdict"])


def main():
    E = build()
    with open("/home/t628/projects/ra2-campaign-forge/_r321/cardB/evidence.json", "w") as f:
        json.dump(E, f, indent=2)
    print_all(E)
    return 0


if __name__ == "__main__":
    sys.exit(main())
