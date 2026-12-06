#!/usr/bin/env python3
# S480-R480-A : SetLastError / GetModuleHandleA static IAT call-chain forensics
# t628 local only. No process launch, no injection. Full .text uses raw bytes.find;
# capstone detail is enabled ONLY on individual hit addresses / tiny windows.
import os, sys, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r480", "cardA")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGETS = ["SetLastError", "GetModuleHandleA"]
POSCTRL = "HeapFree"
CARD_EXPECT = {"SetLastError": (121, 0x271), "GetModuleHandleA": (92, 0x126)}

def main():
    raw = open(EXE, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(data=raw, fast_load=False)   # keyword form avoids os.stat(bytes)
    base = pe.OPTIONAL_HEADER.ImageBase

    secs = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin1")
        secs.append(dict(name=nm, va=s.VirtualAddress,
                         vsize=s.Misc_VirtualSize, raw=s.PointerToRawData,
                         rsize=s.SizeOfRawData))
    text = next(s for s in secs if s["name"] == ".text")
    tb = raw[text["raw"]:text["raw"] + text["rsize"]]

    def rva2off(rva):
        for s in secs:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return s["raw"] + (rva - s["va"])
        raise ValueError("unmapped rva %x" % rva)
    def va2off(va): return rva2off(va - base)
    def off2va(off):
        for s in secs:
            if s["raw"] <= off < s["raw"] + s["rsize"]:
                return base + s["va"] + (off - s["raw"])
        raise ValueError("unmapped off %x" % off)

    # ---------- 1. independent PE import derivation ----------
    imports = {}
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        dll = d.dll.decode("latin1").lower()
        if dll != "kernel32.dll":
            continue
        ft, oft = d.struct.FirstThunk, d.struct.OriginalFirstThunk
        for i, imp in enumerate(d.imports):
            nm = imp.name.decode("latin1") if imp.name else None
            if nm not in TARGETS + [POSCTRL]:
                continue
            lval = struct.unpack_from("<I", raw, rva2off(oft + 4*i))[0]
            ival = struct.unpack_from("<I", raw, rva2off(ft + 4*i))[0]
            nameoff = rva2off(lval)
            hint = struct.unpack_from("<H", raw, nameoff)[0]
            iat_va = base + ft + 4*i
            ioff = rva2off(ft + 4*i)
            loff = rva2off(oft + 4*i)
            imports[nm] = dict(
                dll=dll, idx=i, hint=hint,
                iat_va=iat_va, iat_va_from_pefile=imp.address,
                first_thunk=ft, original_first_thunk=oft,
                lookup_value=lval, iat_value=ival,
                iat_slot_file_off=ioff, lookup_slot_file_off=loff,
                iat_slot_16bytes=raw[ioff:ioff+16].hex(),
                lookup_slot_16bytes=raw[loff:loff+16].hex(),
                import_by_name_around=raw[max(0, nameoff-16):nameoff+64].hex(),
                name_bytes_at_hint=raw[nameoff:nameoff+2+len(nm)+1].hex(),
            )

    # ---------- 2. raw-byte anchor scans over the whole .text ----------
    def scan(opcode, val):
        pat = bytes([0xff, opcode]) + struct.pack("<I", val & 0xffffffff)
        out, st = [], 0
        while True:
            k = tb.find(pat, st)
            if k < 0: break
            out.append(base + text["va"] + k)
            st = k + 1
        return out

    anchors, controls = {}, {}
    for nm in TARGETS + [POSCTRL]:
        v = imports[nm]["iat_va"]
        anchors[nm] = {"ff15": scan(0x15, v), "ff25": scan(0x25, v)}
        controls[nm] = {
            "ff15_plus1": scan(0x15, v+1), "ff25_plus1": scan(0x25, v+1),
            "ff15_plus2": scan(0x15, v+2), "ff25_plus2": scan(0x25, v+2),
            "ff15_lastbyte01": scan(0x15, (v & ~0xff) | 1),
            "ff25_lastbyte01": scan(0x25, (v & ~0xff) | 1),
            "ff15_deadbeef": scan(0x15, 0xdeadbeef),
            "ff25_deadbeef": scan(0x25, 0xdeadbeef),
        }

    # ---------- 3. selective capstone: lite for boundaries, detail only on hits ----------
    mdL = Cs(CS_ARCH_X86, CS_MODE_32); mdL.detail = False
    mdD = Cs(CS_ARCH_X86, CS_MODE_32); mdD.detail = True

    def detail(insn):
        off = va2off(insn.address)
        b = raw[off:off + insn.size]
        for x in mdD.disasm(b, insn.address):
            ops = []
            for o in x.operands:
                e = dict(type=str(o.type), access=str(o.access), size=o.size)
                if o.type == X86_OP_REG:
                    e["reg"] = x.reg_name(o.reg)
                elif o.type == X86_OP_IMM:
                    e["imm"] = hex(o.imm & 0xffffffffffffffff)
                elif o.type == X86_OP_MEM:
                    e["mem"] = dict(
                        base=x.reg_name(o.mem.base) if o.mem.base else None,
                        index=x.reg_name(o.mem.index) if o.mem.index else None,
                        scale=o.mem.scale, disp=hex(o.mem.disp & 0xffffffffffffffff))
                ops.append(e)
            return dict(addr=hex(x.address), bytes=b.hex(), mnemonic=x.mnemonic,
                        op_str=x.op_str, operands=ops)
        return None

    def window(va, nback=10, nfwd=10):
        off = va2off(va)
        for d in range(0, 64):
            so = off - d
            if so < text["raw"]: continue
            end = min(off + 160, text["raw"] + text["rsize"])
            seq = list(mdL.disasm(raw[so:end], off2va(so), count=80))
            for j, x in enumerate(seq):
                if x.address == va:
                    return seq[max(0, j-nback):j+nfwd+1]
        return []

    # extended backward window for EAX / argument provenance: disassemble a tiny
    # contiguous slice from the last ret/int3 (bounded), detail on that slice only.
    def provenance(va):
        off = va2off(va)
        lo = max(text["raw"], off - 0x180)
        seq = list(mdL.disasm(raw[lo:off+8], off2va(lo), count=512))
        j = next((i for i, x in enumerate(seq) if x.address == va), None)
        if j is None:
            return dict(pre=[])
        start = 0
        for i in range(j-1, max(-1, j-80), -1):
            if seq[i].mnemonic.startswith("ret") or seq[i].mnemonic == "int3":
                start = i + 1
                break
        pre = seq[start:j+1]
        out = []
        for x in pre[-24:]:
            d = detail(x)
            if d is None:
                continue
            if x.mnemonic == "push" and x.op_str.startswith("0x"):
                try:
                    a = int(x.op_str, 16) & 0xffffffff
                    fo = va2off(a)
                    chunk = raw[fo:fo+64]
                    s = chunk.split(b"\x00")[0]
                    if 1 <= len(s) <= 48 and all(32 <= c < 127 for c in s):
                        d["push_constant_ascii"] = s.decode("ascii")
                except Exception:
                    pass
            out.append(d)
        return dict(pre=out)

    hit_details = []
    for nm in TARGETS:
        for op in ("ff15", "ff25"):
            for va in anchors[nm][op]:
                ctx = window(va)
                ctxd = []
                for i in ctx:
                    d = detail(i)
                    if d is not None:
                        ctxd.append(d)
                hit_details.append(dict(
                    target=nm, opcode=op, va=hex(va), file_off=hex(va2off(va)),
                    raw6=raw[va2off(va):va2off(va)+6].hex(),
                    context=ctxd,
                    provenance=provenance(va),
                ))

    # ---------- 4. candidate function entry + E8 inbound ----------
    # Candidate entry is an instruction-aligned site that is a direct E8 call
    # target from elsewhere in .text AND is followed by a contiguous (no ret/int3/jmp)
    # instruction stream reaching the hit. This avoids guessing fixed prologues.
    def entry_candidates(va):
        off = va2off(va)
        lo = max(text["raw"], off - 0x1000)
        out = []
        # (a) direct E8 call target that reaches the hit without ret/int3/jmp
        st = lo
        while True:
            k = tb.find(b"\xe8", st, off)
            if k < 0:
                break
            rel = struct.unpack_from("<i", tb, k+1)[0]
            cand = (base + text["va"] + k + 5 + rel) & 0xffffffff
            if text["va"] <= (cand - base) < text["va"] + text["vsize"] and cand <= va:
                soff = cand - base - text["va"]
                eoff = off - text["raw"]
                seq = list(mdL.disasm(tb[soff:eoff+8], cand, count=8192))
                if any(x.address == va for x in seq):
                    before = [x for x in seq if x.address < va]
                    if not any(x.mnemonic.startswith("ret") or x.mnemonic == "int3"
                               or x.mnemonic.startswith("jmp") for x in before):
                        out.append(cand)
            st = k + 1
        # (b) last ret/int3 before hit (linear-scan fragment boundary)
        seq = list(mdL.disasm(raw[max(text["raw"],off-0x180):off+8],
                              off2va(max(text["raw"],off-0x180)), count=512))
        j = next((i for i,x in enumerate(seq) if x.address == va), None)
        if j is not None:
            for i in range(j-1, max(-1,j-80), -1):
                if seq[i].mnemonic.startswith("ret") or seq[i].mnemonic == "int3":
                    out.append(seq[i+1].address)
                    break
        return sorted(set(out))

    def e8_inbound(target_va):
        cnt, sites, st = 0, [], 0
        while True:
            k = tb.find(b"\xe8", st)
            if k < 0: break
            if k + 5 <= len(tb):
                rel = struct.unpack_from("<i", tb, k+1)[0]
                src = base + text["va"] + k
                if (src + 5 + rel) & 0xffffffff == target_va & 0xffffffff:
                    cnt += 1; sites.append(hex(src))
            st = k + 1
        return cnt, sites

    entries = {}
    for h in hit_details:
        va = int(h["va"], 16)
        cands = entry_candidates(va)
        entries[h["va"] + "|" + h["opcode"]] = {
            "candidates": [hex(c) for c in cands],
            "e8_inbound_to_candidates": {hex(c): e8_inbound(c) for c in cands},
            "e8_inbound_to_hit": e8_inbound(va),
            "stable_entry": (len(cands) == 1 and e8_inbound(cands[0])[0] > 0),
        }

    # ---------- 5. self-tests ----------
    selftests = {}
    selftests["sha256"] = (sha == EXPECT_SHA, sha)
    for nm in TARGETS + [POSCTRL]:
        im = imports[nm]
        selftests[nm+"_iat_matches_pefile"] = (im["iat_va"] == im["iat_va_from_pefile"],
                                               hex(im["iat_va"]), hex(im["iat_va_from_pefile"]))
        selftests[nm+"_iat_eq_ft_plus_idx4"] = (
            im["iat_va"] == base + im["first_thunk"] + 4*im["idx"], True)
    for nm in TARGETS:
        exp = CARD_EXPECT[nm]
        got = (imports[nm]["idx"], imports[nm]["hint"])
        selftests[nm+"_card_idx_hint"] = (got == exp, got, exp)
    ctrl_bad = {}
    for nm in TARGETS:
        for k, v in controls[nm].items():
            ctrl_bad[nm+"_"+k] = (len(v) == 0, len(v), [hex(x) for x in v])
    selftests["negative_controls_all_zero"] = all(x[0] for x in ctrl_bad.values())
    selftests["negative_control_detail"] = ctrl_bad
    pc = anchors[POSCTRL]
    selftests["heapfree_positive_control"] = (
        len(pc["ff15"]) + len(pc["ff25"]) > 0,
        len(pc["ff15"]), len(pc["ff25"]),
        [hex(x) for x in pc["ff15"]], [hex(x) for x in pc["ff25"]])

    evidence = dict(
        meta=dict(card="S480-R480-A", family="hy4", role="executor",
                  file=EXE, sha256=sha, size=len(raw),
                  pefile_version=pefile.__version__),
        pe=dict(image_base=hex(base), entry_point=hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                sections=secs, text_va=hex(text["va"]), text_vsize=text["vsize"],
                text_raw=text["raw"], text_rsize=text["rsize"]),
        imports=imports, anchors=anchors, controls=controls,
        hit_details=hit_details, entries=entries, selftests=selftests,
    )

    os.makedirs(OUTDIR, exist_ok=True)
    with open(os.path.join(OUTDIR, "evidence.json"), "w") as f:
        json.dump(evidence, f, indent=2)

    # ---------- 6. full human-readable report ----------
    print("FILE", EXE, "size", len(raw), "sha256", sha)
    print("PE base", hex(base), "EP", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    for s in secs:
        print("SEC", s["name"], "VA", hex(s["va"]), "VSz", hex(s["vsize"]),
              "Raw", hex(s["raw"]), "RSz", hex(s["rsize"]))
    for nm in TARGETS + [POSCTRL]:
        im = imports[nm]
        print("\nIMPORT", nm, "idx", im["idx"], "hint", hex(im["hint"]),
              "IATVA", hex(im["iat_va"]), "pefile", hex(im["iat_va_from_pefile"]))
        print("  FT", hex(im["first_thunk"]), "OFT", hex(im["original_first_thunk"]),
              "lookup", hex(im["lookup_value"]), "iat_value", hex(im["iat_value"]))
        print("  IAT16", im["iat_slot_16bytes"], "LUT16", im["lookup_slot_16bytes"])
        print("  name_table_around", im["import_by_name_around"])
        print("  ff15", [hex(x) for x in anchors[nm]["ff15"]],
              "ff25", [hex(x) for x in anchors[nm]["ff25"]])
        for k, v in controls[nm].items():
            print("  CTRL", k, len(v), [hex(x) for x in v])
    print("\nHIT DETAILS")
    for h in hit_details:
        print(" ", h["target"], h["opcode"], h["va"], h["raw6"])
        for c in h["context"]:
            print("     ", c["addr"], c["bytes"], c["mnemonic"], c["op_str"],
                  [o.get("reg") or o.get("imm") or o.get("mem") for o in c["operands"]])
    print("\nENTRY/E8")
    for k, v in entries.items():
        print(" ", k, "cands", v["candidates"], "e8_to_hit", v["e8_inbound_to_hit"],
              "e8_to_cands", v["e8_inbound_to_candidates"], "stable", v["stable_entry"])
    print("\nSELFTESTS")
    for k, v in selftests.items():
        print(" ", k, v)
    print("\nALL_SELFTESTS_PASS",
          all((v[0] if isinstance(v, tuple) else v) for v in selftests.values()
              if not isinstance(v, dict)))

if __name__ == "__main__":
    main()
