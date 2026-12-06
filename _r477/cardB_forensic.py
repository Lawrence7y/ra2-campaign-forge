#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R477 Card B -- independent GetTickCount anchor / import forensic.

Independent path: parse KERNEL32 import descriptors manually (no assumption of
IAT=0x7E1138), compute anchor from OFT/FT arrays, search raw file bytes, sweep
.text with capstone disasm_lite (streaming, no detail objects), then decode only
hit sites with detail=True.  Includes positive/negative self-tests.
"""
import os
import sys
import struct
import hashlib
import collections

import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32,
                      CS_OP_REG, CS_OP_MEM, CS_OP_IMM)

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
PE_PATH = os.path.join(PROJ, "ra2bench", "gamemd.exe")
TARGET = "GetTickCount"
MAX_DETAIL = 24


def hx(v):
    return "0x%08x" % v


def sname(s):
    return s.Name.decode("latin1").rstrip("\0") if s is not None else "<none>"


def sec_of_rva(pe, rva):
    for s in pe.sections:
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + span:
            return s
    return None


def sec_of_off(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s
    return None


def va_to_off(pe, va):
    ib = pe.OPTIONAL_HEADER.ImageBase
    rva = va - ib
    if rva < 0:
        return None
    s = sec_of_rva(pe, rva)
    if s is None:
        return None
    d = rva - s.VirtualAddress
    if d >= s.SizeOfRawData:
        return None
    return s.PointerToRawData + d


def off_to_va(pe, off):
    s = sec_of_off(pe, off)
    if s is None:
        return None
    return pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress + (off - s.PointerToRawData)


def find_all(raw, needle):
    out = []
    start = 0
    while True:
        i = raw.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def iter_lite(md, code, va):
    """Streaming lite disassembly; never materialises a full insn list."""
    if hasattr(md, "disasm_lite"):
        for a, sz, m, o in md.disasm_lite(code, va):
            yield a, sz, m, o
    else:  # fallback: detail stays OFF, generator still streamed
        for ins in md.disasm(code, va):
            yield ins.address, ins.size, ins.mnemonic, ins.op_str


def iter_lite_blocks(md, code, va, block=0x10000,
                     shifts=(0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 24, 32)):
    """64KB-bounded streaming lite sweep with multi-origin resync.

    Long linear sweeps of .text stop early at HLT/invalid padding (observed
    at 0x46f5a0).  For each 64KB block, decode from up to 8 starting offsets
    and union the results keyed by address.  Only lightweight (size, mnemonic,
    op_str) tuples are held -- never Capstone detail=True insn objects.
    Blocks are processed one at a time so no full-segment insn list persists.
    """
    pos = 0
    total = len(code)
    while pos < total:
        end = min(pos + block, total)
        chunk = code[pos:end]
        cva = va + pos
        seen = {}
        for sh in shifts:
            if sh >= len(chunk):
                continue
            for a, sz, m, o in iter_lite(md, chunk[sh:], cva + sh):
                seen[a] = (sz, m, o)
        for a in sorted(seen):
            sz, m, o = seen[a]
            yield a, sz, m, o
        # advance to the next aligned 64KB boundary regardless of decode fate
        pos = end

def manual_imports(pe, raw, dll=b"kernel32.dll"):
    desc = None
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        if d.dll.lower() == dll:
            desc = d
            break
    if desc is None:
        raise RuntimeError("import descriptor not found")
    ib = pe.OPTIONAL_HEADER.ImageBase
    oft = desc.struct.OriginalFirstThunk or desc.struct.FirstThunk
    ft = desc.struct.FirstThunk
    entries = []
    idx = 0
    while True:
        oo = va_to_off(pe, ib + oft + idx * 4)
        fo = va_to_off(pe, ib + ft + idx * 4)
        if oo is None or fo is None:
            break
        oft_val = struct.unpack_from("<I", raw, oo)[0]
        ft_val = struct.unpack_from("<I", raw, fo)[0]
        if oft_val == 0:
            break
        if oft_val & 0x80000000:
            hint = None
            name = "<ordinal:%d>" % (oft_val & 0xFFFF)
        else:
            hn = va_to_off(pe, ib + oft_val)
            if hn is None:
                raise RuntimeError("hint/name RVA unmapped")
            hint = struct.unpack_from("<H", raw, hn)[0]
            end = raw.find(b"\0", hn + 2)
            if end < 0:
                raise RuntimeError("unterminated import name")
            name = raw[hn + 2:end].decode("latin1")
        entries.append(dict(idx=idx, hint=hint, name=name, oft=oft_val,
                            ft=ft_val, iat_va=ib + ft + idx * 4))
        idx += 1
    return dict(oft=oft, ft=ft, tds=desc.struct.TimeDateStamp,
                entries=entries, dll=desc.dll.decode("latin1"))


def decode_context(pe, raw, md_lite, md_det, hit_va, before=8, after=8, span=72):
    text = sec_of_rva(pe, hit_va - pe.OPTIONAL_HEADER.ImageBase)
    if text is None:
        return None
    tva = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
    tro = text.PointerToRawData
    lo = max(tva, hit_va - span)
    hi = min(tva + text.SizeOfRawData, hit_va + span)
    code = raw[tro + (lo - tva):tro + (hi - tva)]
    bounds = []
    for a, sz, m, o in iter_lite(md_lite, code, lo):
        bounds.append((a, sz, m, o))
        if a + sz >= hi:
            break
    pos = next((i for i, b in enumerate(bounds) if b[0] == hit_va), None)
    if pos is None:
        # resync attempt: try shifted starts until one lands exactly on hit
        for shift in range(1, 17):
            nlo = max(tva, hit_va - span - shift)
            c2 = raw[tro + (nlo - tva):tro + (hi - tva)]
            bb = list(iter_lite(md_lite, c2, nlo))
            p2 = next((i for i, b in enumerate(bb) if b[0] == hit_va), None)
            if p2 is not None:
                bounds, pos = bb, p2
                break
    if pos is None:
        return None
    sel = bounds[max(0, pos - before): min(len(bounds), pos + after + 1)]
    rows = []
    for a, sz, m, o in sel:
        off = tro + (a - tva)
        ins = next(md_det.disasm(raw[off:off + max(sz, 16)], a, count=1), None)
        if ins is None:
            rows.append((a, sz, m, o, [], [], "detail-decode FAILED"))
            continue
        rr = [ins.reg_name(r) for r in ins.regs_read]
        rw = [ins.reg_name(r) for r in ins.regs_write]
        ops = []
        for op in ins.operands:
            if op.type == CS_OP_REG:
                ops.append(ins.reg_name(op.reg))
            elif op.type == CS_OP_MEM:
                b = ins.reg_name(op.mem.base) if op.mem.base else ""
                i = ins.reg_name(op.mem.index) if op.mem.index else ""
                ops.append("[%s%s%s%s]" % (b, "+" if b and i else "",
                                            i, ("*%d" % op.mem.scale) if i else ""))
            elif op.type == CS_OP_IMM:
                ops.append(hx(op.imm))
            else:
                ops.append("?")
        rows.append((a, ins.size, ins.mnemonic, ins.op_str or ",".join(ops), rr, rw,
                     "hit" if a == hit_va else ""))
    return rows


def main():
    with open(PE_PATH, "rb") as f:
        raw = f.read()
    pe = pefile.PE(PE_PATH)
    ib = pe.OPTIONAL_HEADER.ImageBase
    text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    tva = ib + text.VirtualAddress
    tro = text.PointerToRawData
    tsz = text.SizeOfRawData

    print("=== [ENV] ===")
    print("pe_path=%s" % PE_PATH)
    print("file_size=%d" % len(raw))
    print("file_sha256=%s" % hashlib.sha256(raw).hexdigest())
    print("image_base=%s entry_point=%s" % (hx(ib), hx(ib + pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
    print("capstone/pefile versions printed via modules: capstone=%s pefile=%s" %
          (getattr(__import__("capstone"), "__version__", "?"),
           getattr(pefile, "__version__", "?")))
    print("text_sec VA=%s VSize=%08x RawPtr=%08x RawSize=%08x" %
          (hx(tva), text.Misc_VirtualSize, tro, tsz))
    for s in pe.sections:
        print("section %-8s VA=%s RawPtr=%08x RawSize=%08x" %
              (sname(s), hx(ib + s.VirtualAddress), s.PointerToRawData, s.SizeOfRawData))

    # ---------- manual import parsing (independent of imp.address) ----------
    imp = manual_imports(pe, raw)
    ents = imp["entries"]
    byname = {e["name"]: e for e in ents}
    if TARGET not in byname:
        print("FATAL: %s absent from import table" % TARGET)
        return 2
    gt = byname[TARGET]
    iat_va = gt["iat_va"]              # derived, NOT assumed
    anchor = struct.pack("<I", iat_va)

    print()
    print("=== [IMPORT_TABLE] ===")
    print("dll=%s descriptor OriginalFirstThunk=%s FirstThunk=%s TimeDateStamp=%08x" %
          (imp["dll"], hx(imp["oft"]), hx(imp["ft"]), imp["tds"]))
    print("manually walked entries=%d" % len(ents))
    print("first 8 entries (idx/hint/name/IAT VA):")
    for e in ents[:8]:
        print("  idx=%03d hint=%-4s %-28s IAT=%s" %
              (e["idx"], e["hint"], e["name"], hx(e["iat_va"])))
    print("neighbours of %s:" % TARGET)
    for j in (gt["idx"] - 1, gt["idx"], gt["idx"] + 1):
        e = ents[j]
        print("  idx=%03d hint=%-4s %-28s IAT=%s %s" %
              (e["idx"], e["hint"], e["name"], hx(e["iat_va"]),
               "<<< TARGET" if e["name"] == TARGET else ""))
    print("TARGET=%s idx=%d hint=%s OFT_val=%s FT_val=%s pefile_imp.address=%s" %
          (TARGET, gt["idx"], gt["hint"], hx(gt["oft"]), hx(gt["ft"]),
           hx(next(i.address for i in pe.DIRECTORY_ENTRY_IMPORT
                   if i.dll.lower() == b"kernel32.dll"
                   for i in i.imports if i.name == b"GetTickCount"))))
    print("derived IAT VA=%s  bare anchor bytes=%s" % (hx(iat_va), anchor.hex(" ")))
    print("IAT-VA-independent check: ImageBase(%s)+FirstThunk(%s)+idx*4(%d)=%s" %
          (hx(ib), hx(imp["ft"]), gt["idx"] * 4,
           hx(ib + imp["ft"] + gt["idx"] * 4)))

    # ---------- self tests ----------
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    md_det = Cs(CS_ARCH_X86, CS_MODE_32)
    md_det.detail = True
    backend = "disasm_lite" if hasattr(md_lite, "disasm_lite") else "disasm(detail=False)"
    synth = b"\x90\x90\x90\x90" + b"\xff\x15" + anchor + b"\x90\x90"
    synth_hits = [(a, sz, m, o) for a, sz, m, o in iter_lite(md_lite, synth, 0x1000)]
    synth_call = [x for x in synth_hits if x[2] == "call"]
    synth_tgt = struct.unpack("<I", synth[6:10])[0]
    synth_neg = b"\x90" * 16 + b"\xff\x15" + struct.pack("<I", iat_va + 1)
    print()
    print("=== [SELFTEST] ===")
    print("backend=%s (streaming generator; no full detail=True list)" % backend)
    print("POS synthetic ff15+anchor: search_hits=%d lite_call_count=%d lite_call_mnem=%s decoded_target=%s" %
          (len(find_all(synth, anchor)), len(synth_call),
           synth_call[0][2] if synth_call else "<none>", hx(synth_tgt)))
    print("NEG synthetic wrong+1 anchor: raw_hits=%d" % len(find_all(synth_neg, struct.pack("<I", iat_va + 1))))
    det_s = next(md_det.disasm(b"\xff\x15" + anchor, 0x1000, count=1), None)
    print("DETAIL synthetic call: mnem=%s op=%s" %
          (det_s.mnemonic if det_s else "<none>", det_s.op_str if det_s else ""))

    # ---------- raw file byte search ----------
    raw_hits = find_all(raw, anchor)
    print()
    print("=== [RAW_ANCHOR_HITS] ===")
    print("bare anchor %s raw-file hit count=%d" % (anchor.hex(" "), len(raw_hits)))
    for off in raw_hits[:200]:
        s = sec_of_off(pe, off)
        print("  off=%08x va=%s section=%-8s bytes=%s" %
              (off, hx(off_to_va(pe, off)) if off_to_va(pe, off) is not None else "<unmapped>",
               sname(s), raw[off - 2:off + 6].hex(" ")))
    if len(raw_hits) > 200:
        print("  ... %d more omitted in listing (count above is complete)" % (len(raw_hits) - 200))

    pat = b"\xff\x15" + anchor
    raw_call_offs = find_all(raw, pat)
    raw_call_sites = set(off_to_va(pe, o) for o in raw_call_offs)
    raw_call_sites.discard(None)
    raw_text_call_sites = set(v for v in raw_call_sites if tva <= v < tva + tsz)
    print("raw 6-byte 'ff15+anchor' pattern hits=%d  (VA list follows)" % len(raw_call_offs))
    for o in raw_call_offs[:200]:
        print("  off=%08x va=%s section=%s" %
              (o, hx(off_to_va(pe, o)) if off_to_va(pe, o) is not None else "<unmapped>",
               sname(sec_of_off(pe, o))))

    # ---------- controls ----------
    controls = [
        ("anchor+1 wrong", struct.pack("<I", iat_va + 1)),
        ("anchor+2 wrong", struct.pack("<I", iat_va + 2)),
        ("last-byte-01 wrong", bytes([anchor[0], anchor[1], anchor[2], 0x01])),
        ("deadbeef control", bytes.fromhex("ef be ad de")),
    ]
    hf = byname.get("HeapFree")
    if hf:
        controls.append(("HeapFree bare anchor POS control", struct.pack("<I", hf["iat_va"])))
    print()
    print("=== [CONTROLS] ===")
    for label, needle in controls:
        c = find_all(raw, needle)
        print("%-34s needle=%s count=%d %s" %
              (label, needle.hex(" "), len(c),
               "" if len(c) == 0 else "first_off=" + ",".join("%08x" % x for x in c[:8])))

    # ---------- disasm_lite full .text linear sweep ----------
    ref_names = ["VirtualProtect", "GetSystemTime", "GetTickCount",
                 "HeapFree", "QueryPerformanceCounter", "Sleep"]
    ref_va = {byname[n]["iat_va"]: n for n in ref_names if n in byname}
    ref_raw = {n: len(find_all(raw, b"\xff\x15" + struct.pack("<I", byname[n]["iat_va"])))
               for n in ref_names if n in byname}
    lite_hits = []
    lite_ref = collections.Counter()
    call_total = 0
    ff15_total = 0
    insn_total = 0
    block_seen = set()
    text_code = raw[tro:tro + tsz]
    for a, sz, m, o in iter_lite_blocks(md_lite, text_code, tva):
        insn_total += 1
        block_seen.add((a - tva) // 0x10000)
        if m != "call":
            continue
        call_total += 1
        of = a - tva
        if of + 6 > tsz:
            continue
        if raw[tro + of] != 0xFF or raw[tro + of + 1] != 0x15:
            continue
        ff15_total += 1
        tgt = struct.unpack_from("<I", raw, tro + of + 2)[0]
        if tgt == iat_va:
            lite_hits.append((a, sz, m, o))
        if tgt in ref_va:
            lite_ref[ref_va[tgt]] += 1

    print()
    print("=== [LITE_SWEEP] ===")
    print("swept .text VA=%s..%s bytes=%d with backend=%s (64KB multi-origin resync)" %
          (hx(tva), hx(tva + tsz), tsz, backend))
    print("blocks touched=%d of %d ; distinct lite insns=%d" %
          (len(block_seen), (tsz + 0xFFFF) // 0x10000, insn_total))
    print("all 'call' instructions decoded=%d ; ff15 indirect calls=%d" % (call_total, ff15_total))
    print("ff15 target == %s : %d sites" % (hx(iat_va), len(lite_hits)))
    for a, sz, m, o in lite_hits[:200]:
        print("  VA=%s size=%d %s %s" % (hx(a), sz, m, o))
    lite_sites = set(a for a, _, _, _ in lite_hits)
    # Independent per-site lite decode to resolve block-boundary misses.
    site_decode = {}
    for off in raw_call_offs:
        va = off_to_va(pe, off)
        if va is None or not (tva <= va < tva + tsz):
            continue
        ins = next(md_lite.disasm(raw[off:off + 8], va, count=1), None)
        site_decode[va] = "%s %s" % (ins.mnemonic, ins.op_str) if ins else "<decode FAIL>"
    print("per-site independent lite decode of all raw ff15+anchor sites:")
    for va in sorted(raw_text_call_sites):
        print("  %s -> %s" % (hx(va), site_decode.get(va, "?")))
    verified_sites = set(va for va, d in site_decode.items()
                         if d.startswith("call ") and "0x%x" % iat_va in d.lower())
    print("verified ff15 call sites (lite decoded target == %s) = %d" %
          (hx(iat_va), len(verified_sites)))
    print("lite block-scan hit set == raw text ff15+anchor VA set ? %s" %
          (lite_sites == raw_text_call_sites))
    print("  blockscan_only=%s" % sorted(hx(v) for v in (lite_sites - raw_text_call_sites)))
    print("  raw_only      =%s" % sorted(hx(v) for v in (raw_text_call_sites - lite_sites)))
    print("verified set == raw text ff15+anchor VA set ? %s" %
          (verified_sites == raw_text_call_sites))
    print("reference API anchors (raw ff15 pattern count / lite ff15 call count):")
    for n in ref_names:
        if n in ref_raw:
            print("  %-24s IAT=%s raw=%d lite=%d" %
                  (n, hx(byname[n]["iat_va"]), ref_raw[n], lite_ref[n]))

    # ---------- detail re-decode at hit sites ----------
    print()
    print("=== [DETAIL_CONTEXT] ===")
    if not verified_sites:
        print("zero verified hit sites: no detail decode performed; see [VERDICT] for H3 basis.")
    for a in sorted(verified_sites)[:MAX_DETAIL]:
        rows = decode_context(pe, raw, md_lite, md_det, a)
        print("--- call site %s ---" % hx(a))
        if rows is None:
            print("  context decode FAILED")
            continue
        for ra, rsz, rm, ro, rr, rw, tag in rows:
            print("  %-13s %-8s %-38s R={%s} W={%s} %s" %
                  (hx(ra), rm, ro[:38], ",".join(rr), ",".join(rw), tag))
        after = [r for r in rows if r[0] > a]
        eax_use = [r for r in after if "eax" in r[4] or "eax" in r[5] or "eax" in r[3].lower()]
        print("  EAX write-back domain (next insns touching eax): %s" %
              ("; ".join("%s %s %s R={%s} W={%s}" %
                         (hx(r[0]), r[2], r[3], ",".join(r[4]), ",".join(r[5]))
                         for r in eax_use[:6]) if eax_use else "<none in window>"))
    if len(verified_sites) > MAX_DETAIL:
        print("... detail context capped at %d of %d sites" % (MAX_DETAIL, len(verified_sites)))

    # ---------- verdict ----------
    print()
    print("=== [VERDICT] ===")
    print("H1 (import present + >=1 direct ff15 call, verified set == raw set): %s" %
          ("CONFIRMED" if (len(verified_sites) > 0 and
                           verified_sites == raw_text_call_sites and len(raw_hits) > 0)
           else "REJECTED"))
    print("H2 (import present, anchor bytes exist, but no ff15 call site): %s" %
          ("CONFIRMED" if (len(verified_sites) == 0 and len(raw_hits) > 0) else "REJECTED"))
    print("H3 (bare anchor zero hits in whole file => dead import): %s" %
          ("CONFIRMED" if len(raw_hits) == 0 else "REJECTED"))
    vp = ref_raw.get("VirtualProtect")
    print("zero-hit same-shape reference (VirtualProtect raw ff15): %s" %
          ("ZERO-HIT (usable as H3 reference)" if vp == 0 else "count=%d (not zero-hit)" % vp))
    print()
    print("=== [CROSSCHECK_WITH_CARD_A] ===")
    print("independent derivation: descriptor OFT/FT walk -> idx=%d hint=%s IAT=%s anchor=%s" %
          (gt["idx"], gt["hint"], hx(iat_va), anchor.hex(" ")))
    print("card A should be checked against: IAT=0x7E1138, raw anchor hits=%d, verified ff15 call sites=%d, block-scan sites=%d, verified_set==raw_set=%s" %
          (len(raw_hits), len(verified_sites), len(lite_hits),
           verified_sites == raw_text_call_sites))
    print("if card A used pefile imp.address or Ghidra decompilation only, defer to raw-byte + lite set in this card.")
    print("=== DONE ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
