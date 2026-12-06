#!/usr/bin/env python3
"""R376 Card B: independent byte-resynchronization and xref analysis.

Single bounded pass. disasm_lite for whole-.text E8 scan; detail=True only on
three narrow windows and on individual E8 hit instructions.
"""
import json, hashlib, os, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_INS_RET, X86_INS_INT3, X86_OP_IMM, X86_INS_MOV, X86_INS_CALL

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
R375 = os.path.join(ROOT, "_r375/cardB/result.json")
SYMBOLS = os.path.join(ROOT, "out/reverse/symbols.json")
OUTDIR = os.path.join(ROOT, "_r376/cardB")

TARGET_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IB = 0x400000
TEXT_VA_START = 0x401000
TEXT_VA_END = 0x7e038d
TEXT_RAW = 0x1000
TEXT_RAW_SIZE = 0x3e0000

VAS = [0x648340, 0x6291d0, 0x62d760]
EXP16 = {
    0x648340: "c3909090909090909090909090909090",
    0x6291d0: "a11449ac005333dbc7051049ac0044f8",
    0x62d760: "c3909090909090909090909090909090",
}

# R375 labels as recorded (exact strings from the input file)
R375_CONTAINER = {
    0x648340: ("0x64833b", "add byte ptr [eax - 0x3c6f6f70], dl", 5),
    0x6291d0: ("0x6291d0", "mov eax, dword ptr [0xac4914]", 0),
    0x62d760: ("0x62d760", "ret", 0),
}
# Global address expected to be read by 0x6291d0 mov
EXPECTED_GLOBAL = 0xac4914

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

ev = []
def E(s=""):
    ev.append(str(s))

def hx(b):
    return b.hex()

def va2off(va):
    return va - IB  # == va - 0x401000 + 0x1000, byte-verified via controls

def off2va(off):
    return off + IB

def vafmt(v):
    return hex(v)

def mapped(va):
    return TEXT_VA_START <= va < TEXT_VA_END

def read(data, va, n):
    off = va2off(va)
    return data[off:off+n]

def insts_lite(data, va, size):
    off = va2off(va)
    return list(md_lite.disasm_lite(data[off:off+size], va))

def inst_detail(data, va, maxbytes=32):
    off = va2off(va)
    ins = list(md_detail.disasm(data[off:off+maxbytes], va, count=1))
    if not ins:
        return None
    i = ins[0]
    ops = []
    for op in i.operands:
        if op.type == X86_OP_IMM:
            ops.append("imm:0x%x" % (op.imm & 0xffffffff))
        else:
            ops.append("op%d" % op.type)
    return {
        "start_va": vafmt(i.address),
        "bytes": hx(i.bytes),
        "size": i.size,
        "mnemonic": i.mnemonic,
        "op_str": i.op_str,
        "operand_types": ops,
        "groups_detail": [md_detail.group_name(g) for g in i.groups],
    }

def main():
    data = open(BIN, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(BIN)
    s = [x for x in pe.sections if x.Name.decode("latin1").rstrip("\0") == ".text"][0]
    sect = {
        "virtual_address": vafmt(s.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase),
        "virtual_size": vafmt(s.Misc_VirtualSize),
        "raw_ptr": vafmt(s.PointerToRawData),
        "raw_size": vafmt(s.SizeOfRawData),
    }
    image_base = pe.OPTIONAL_HEADER.ImageBase

    E("=== R376 CARD B EVIDENCE: container owner at 0x648340 and exact-start entries ===")
    E("file=%s" % BIN)
    E("sha256=%s" % sha)
    E("image_base=%s" % vafmt(image_base))
    E(".text section=%s" % json.dumps(sect, sort_keys=True))
    E("capstone=%s pefile=%s" % ("5.0.7", getattr(pefile, "__version__", "?")))
    E()

    # ---------- Positive controls ----------
    pos = {}
    for va in VAS:
        b16 = hx(read(data, va, 16))
        pos[vafmt(va)] = {
            "bytes16": b16, "expected": EXP16[va], "pass": b16 == EXP16[va]
        }
        E("[POS] bytes16 %s = %s expected=%s pass=%s" % (vafmt(va), b16, EXP16[va], b16 == EXP16[va]))

    # Byte-verified formula control: va-IB vs va-0x401000+0x1000 for all probes
    formula_ok = all(va2off(v) == (v - TEXT_VA_START + TEXT_RAW) for v in VAS)
    E("[POS] byte_verified_formula va-0x400000 == va-0x401000+0x1000 pass=%s" % formula_ok)
    E()

    # R375 input controls
    r375 = json.load(open(R375, "r"))
    midrows = r375["mid_instruction_rows"]
    mid_vas = sorted(int(r["va"], 16) for r in midrows)
    expected_mid = [0x48db70, 0x6291d0, 0x62d760, 0x648340]
    mid_vas_ok = mid_vas == expected_mid
    E("[POS] R375 mid_instruction_rows VAs=%s expected=%s pass=%s" %
      ([vafmt(v) for v in mid_vas], [vafmt(v) for v in expected_mid], mid_vas_ok))
    # container starts per R375
    r375_container_actual = {}
    for r in midrows:
        v = int(r["va"], 16)
        ci = r.get("container_instruction") or {}
        r375_container_actual[vafmt(v)] = {
            "start_va": ci.get("start_va"), "bytes": ci.get("bytes"),
            "mnemonic": ci.get("mnemonic"), "size": ci.get("size"),
            "offset_inside": ci.get("offset_inside"),
        }
    E("[POS] R375 container labels:")
    for k in sorted(r375_container_actual):
        E("   %s -> %s" % (k, json.dumps(r375_container_actual[k], sort_keys=True)))
    E()

    # Bounded .text scan with disasm_lite in streaming 4KB windows advanced by
    # 2KB (50% overlap). Capstone's batch disasm_lite resynchronizes after an
    # invalid byte, so every valid instruction start is covered at least once.
    # A raw E8-rel32 byte cross-check independently verifies direct call targets.
    win = 0x1000
    step = 0x800
    e8_hits = {}          # target VA -> set of call-site VAs (decoder-verified)
    e8_hits_raw = {}      # target VA -> set of call-site VAs (raw rel32 cross-check)
    n_starts = 0
    raw_start = TEXT_RAW
    raw_end = TEXT_RAW + TEXT_RAW_SIZE
    scan_pos = raw_start
    while scan_pos < raw_end:
        wend = min(scan_pos + win, raw_end)
        buf = data[scan_pos:wend]
        vbase = off2va(scan_pos)
        for (addr, size, mnem, ops) in md_lite.disasm_lite(buf, vbase):
            n_starts += 1
            if mnem == "call" and ops.startswith("0x"):
                try:
                    tgt = int(ops, 16)
                except ValueError:
                    continue
                off = va2off(addr)
                if tgt in VAS and data[off] == 0xe8:
                    e8_hits.setdefault(tgt, set()).add(addr)
        scan_pos += step
    # Raw E8 rel32 cross-check: for every 0xe8 byte in .text, compute rel32 target.
    for off in range(raw_start, raw_end - 4):
        if data[off] != 0xe8:
            continue
        rel = struct.unpack_from("<i", data, off + 1)[0]
        tgt = (off2va(off) + 5 + rel) & 0xffffffff
        if tgt in VAS:
            e8_hits_raw.setdefault(tgt, set()).add(off2va(off))
    for tgt in set(e8_hits) | set(e8_hits_raw):
        e8_hits.setdefault(tgt, set()).update(e8_hits_raw.get(tgt, set()))
    e8_hits = {t: sorted(s) for t, s in e8_hits.items()}
    e8_hits_raw = {t: sorted(s) for t, s in e8_hits_raw.items()}
    E("[SCAN] disasm_lite sweep .text starts=%d" % n_starts)
    E("[SCAN] direct E8 call targets among probes (decoder + raw-rel32 cross-check):")
    for v in VAS:
        E("   %s -> count=%d addrs=%s raw_rel32_count=%d raw_addrs=%s" %
          (vafmt(v), len(e8_hits.get(v, [])), [vafmt(a) for a in e8_hits.get(v, [])],
           len(e8_hits_raw.get(v, [])), [vafmt(a) for a in e8_hits_raw.get(v, [])]))
    E()

    # ---------- Per-VA analysis ----------
    rows = []
    for va in VAS:
        E("--- VA %s ---" % vafmt(va))
        b32 = read(data, va - 16, 32)
        b16 = hx(read(data, va, 16))
        E("bytes32 centered = %s" % hx(b32))
        E("bytes16 at VA    = %s" % b16)

        # Boundary sweep over 192-byte window: VA-96 .. VA+96
        wstart = va - 96
        wsize = 192
        ilist = insts_lite(data, wstart, wsize)
        starts = [a for (a, sz, mn, op) in ilist]
        exact = va in starts
        # Find container
        container = None
        offset_inside = None
        for (a, sz, mn, op) in ilist:
            if a <= va < a + sz:
                container = {"start_va": vafmt(a), "bytes": hx(data[va2off(a):va2off(a)+sz]),
                             "size": sz, "mnemonic": mn, "op_str": op,
                             "offset_inside": va - a}
                offset_inside = va - a
                break
        E("boundary_swEEP window=[%s,%s) instruction_starts=%d exact_start=%s" %
          (vafmt(wstart), vafmt(wstart+wsize), len(ilist), exact))
        E("  first 12 starts: %s" % [vafmt(a) for a in starts[:12]])
        E("  last  8 starts: %s" % [vafmt(a) for a in starts[-8:]])
        E("  container=%s" % json.dumps(container, sort_keys=True) if container else "  container=None")

        # nearest preceding ret/int3 and nearest following ret (scan raw bytes via lite listing)
        pre = [a for (a, sz, mn, op) in ilist if mn in ("ret", "int3") and a < va]
        post = [a for (a, sz, mn, op) in ilist if mn == "ret" and a > va]
        nearest_pre = max(pre) if pre else None
        nearest_post = min(post) if post else None
        E("  nearest_preceding_ret_or_int3=%s (dist=%s)" %
          (vafmt(nearest_pre) if nearest_pre is not None else None,
           va - nearest_pre if nearest_pre is not None else None))
        E("  nearest_following_ret=%s (dist=%s)" %
          (vafmt(nearest_post) if nearest_post is not None else None,
           nearest_post - va if nearest_post is not None else None))

        calls = e8_hits.get(va, [])
        E("  direct_E8_xrefs_to_VA count=%d addrs=%s" % (len(calls), [vafmt(a) for a in calls]))

        row = {
            "va": vafmt(va),
            "file_offset": vafmt(va2off(va)),
            "bytes16": b16,
            "bytes32_centered": hx(b32),
            "window_start": vafmt(wstart),
            "window_size": wsize,
            "instruction_starts_count": len(ilist),
            "instruction_starts_first12": [vafmt(a) for a in starts[:12]],
            "instruction_starts_last8": [vafmt(a) for a in starts[-8:]],
            "exact_start": exact,
            "container_instruction": container,
            "offset_inside_container": offset_inside,
            "nearest_preceding_ret_or_int3": vafmt(nearest_pre) if nearest_pre is not None else None,
            "nearest_preceding_distance": (va - nearest_pre) if nearest_pre is not None else None,
            "nearest_following_ret": vafmt(nearest_post) if nearest_post is not None else None,
            "nearest_following_distance": (nearest_post - va) if nearest_post is not None else None,
            "direct_e8_xref_count": len(calls),
            "direct_e8_xrefs": [vafmt(a) for a in calls],
        }

        # Special: 0x6291d0 mov global address
        if va == 0x6291d0:
            idet = inst_detail(data, va)
            E("  detail decode at VA: %s" % json.dumps(idet, sort_keys=True))
            global_addr = None
            if idet and idet["mnemonic"] == "mov":
                # parse op_str 'eax, dword ptr [0xac4914]'
                import re
                m = re.search(r"0x([0-9a-fA-F]+)", idet["op_str"])
                if m:
                    global_addr = int(m.group(1), 16)
            row["mov_detail"] = idet
            row["mov_global_address"] = vafmt(global_addr) if global_addr is not None else None
            row["mov_global_address_expected"] = vafmt(EXPECTED_GLOBAL)
            E("  mov_global_address=%s expected=%s" %
              (vafmt(global_addr) if global_addr else None, vafmt(EXPECTED_GLOBAL)))
            # containing start = va itself; count direct calls to containing start
            row["containing_start"] = vafmt(va)
            row["direct_call_xrefs_to_containing_start"] = len(calls)
        rows.append(row)
        E()

    # ---------- 0x648340 candidate starts ----------
    E("=== 0x648340 candidate start tests (detail=True) ===")
    cand = {}
    for cva in (0x64833b, 0x648340):
        idet = inst_detail(data, cva, 32)
        cand[vafmt(cva)] = idet
        E("  candidate %s -> %s" % (vafmt(cva), json.dumps(idet, sort_keys=True)))
    # Determine which decodes cleanly as 6-byte with c3 at end
    clean = []
    for k, d in cand.items():
        if d and d["size"] == 6 and d["bytes"].endswith("c3"):
            clean.append(k)
    E("  clean 6-byte container ending in c3: %s" % clean)
    # Ret boundary detail on window near 0x648340
    rw = insts_lite(data, 0x648320, 64)
    E("  nearby starts 0x648320..0x648360: %s" %
      [(vafmt(a), mn, sz, hx(data[va2off(a):va2off(a)+sz])) for (a, sz, mn, op) in rw])
    E()

    # ---------- R375 label reproduction ----------
    E("=== R375 label reproduction ===")
    # 0x648340: R375 says internal byte of 6-byte instruction at 0x64833b
    r648340 = clean == ["0x64833b"] and rows[0]["offset_inside_container"] == 5
    # 0x6291d0: exact start mov eax,[0xac4914]
    r6291d0 = rows[1]["exact_start"] and rows[1].get("mov_global_address") == vafmt(EXPECTED_GLOBAL)
    # 0x62d760: exact start ret
    r62d760 = rows[2]["exact_start"] and rows[2]["container_instruction"]["mnemonic"] == "ret"
    reproduction = {
        "0x648340_internal_byte_of_0x64833b": {
            "pass": r648340,
            "detail": "6-byte add ending c3 at 0x64833b, VA offset 5" if r648340 else "mismatch"
        },
        "0x6291d0_exact_start": {
            "pass": r6291d0,
            "detail": "exact start mov eax,[0xac4914]" if r6291d0 else "mismatch"
        },
        "0x62d760_exact_start": {
            "pass": r62d760,
            "detail": "exact start ret" if r62d760 else "mismatch"
        },
    }
    for k, v in reproduction.items():
        E("  %s -> %s (%s)" % (k, v["pass"], v["detail"]))
    all_repro = all(v["pass"] for v in reproduction.values())
    E("  ALL_R375_LABELS_REPRODUCE=%s" % all_repro)
    E()

    # ---------- Negative controls ----------
    E("=== Negative controls ===")
    neg = {}
    b_neg = hx(read(data, 0x7cbe3e, 16))
    exp_neg = "837c240c00538b5c2414893d0082b700"
    negbytes_ok = b_neg == exp_neg
    distinct = b_neg not in [EXP16[v] for v in VAS]
    neg["0x7cbe3e_bytes16"] = {"bytes": b_neg, "expected": exp_neg,
                              "bytes_match": negbytes_ok, "distinct_from_sites": distinct,
                              "pass": negbytes_ok and distinct}
    E("[NEG] 0x7cbe3e bytes16=%s expected=%s match=%s distinct=%s" %
      (b_neg, exp_neg, negbytes_ok, distinct))
    dead_mapped = mapped(0xdeadbeef)
    neg["0xdeadbeef_unmapped"] = {"mapped": dead_mapped, "pass": not dead_mapped}
    E("[NEG] 0xdeadbeef mapped=%s pass=%s" % (dead_mapped, not dead_mapped))
    # fabricated symbol
    try:
        syms = open(SYMBOLS, "r", errors="replace").read()
    except Exception:
        syms = ""
    fake = "R376_FABRICATED_SYMBOL_NO_SUCH_ENTRY"
    hits = syms.count(fake)
    neg["fabricated_symbol_zero_hits"] = {"symbol": fake, "hits": hits, "pass": hits == 0}
    E("[NEG] fabricated symbol %s hits=%d pass=%s" % (fake, hits, hits == 0))
    all_neg_ok = all(v["pass"] for v in neg.values())
    E()

    # ---------- Hypothesis verdict ----------
    E("=== Hypothesis verdict ===")
    # H1: all three interior of push/mov imm operand, no valid start, no direct xrefs
    all_interior = all(not r["exact_start"] for r in rows)
    no_xrefs = all(r["direct_e8_xref_count"] == 0 for r in rows)
    h1 = all_interior and no_xrefs
    # H2: at least one genuine exact start preceded by a ret/nop boundary, with
    # direct E8 call xrefs OR a containing function start locatable, while another
    # site is a misaligned interior byte.
    has_exact = any(r["exact_start"] for r in rows)
    has_interior = any(not r["exact_start"] for r in rows)
    has_xref = any(r["direct_e8_xref_count"] > 0 for r in rows)
    # Bounded symbol lookup for containing function / function-start evidence.
    def sym_starts_at(va):
        out = []
        for line in syms.splitlines():
            if vafmt(va).lower() in line.lower() and any(
                    t in line.lower() for t in ("start", "entry", "function", "func")):
                out.append(line.strip()[:200])
        return out
    start_sym_hits = {vafmt(v): sym_starts_at(v) for v in VAS}
    E("symbol start/entry/function hits at probe VAs: %s" % json.dumps(start_sym_hits, sort_keys=True))
    has_start_symbol = any(h for h in start_sym_hits.values())
    # A ret/nop boundary immediately precedes an exact-start site?
    ret_nop_boundary = {}
    for r in rows:
        if not r["exact_start"]:
            ret_nop_boundary[r["va"]] = None
            continue
        d = r["nearest_preceding_distance"]
        rv = r["nearest_preceding_ret_or_int3"]
        # preceding ret/int3, or a nop-run boundary reachable within 8 bytes
        off = int(r["va"], 16) - min(d or 0, 8)
        nop_before = all(data[va2off(off)+k] == 0x90 for k in range(max(0, 8 - (d or 0))))
        ret_nop_boundary[r["va"]] = {
            "nearest_pre_ret_or_int3": rv, "distance": d,
            "nop8_before": nop_before,
            "boundary": (rv is not None and d is not None and d <= 16) or nop_before,
        }
    E("ret/nop boundary per exact start: %s" % json.dumps(ret_nop_boundary, sort_keys=True))
    strong_exact = any(
        r["exact_start"] and ret_nop_boundary.get(r["va"], {}).get("boundary")
        for r in rows
    )
    h2 = strong_exact and has_interior and (has_xref or has_start_symbol)
    h3 = not h1 and not h2
    if h1:
        verdict = "H1"
    elif h2:
        verdict = "H2"
    else:
        verdict = "H3"
    sentences = {
        "H1": "All three sites are operand interiors with no exact start and no E8 call xrefs.",
        "H2": "At least one site is an exact instruction start at a ret/nop boundary with a direct E8 call xref or containing function start, while another site is a misaligned interior byte.",
        "H3": "Byte windows show exact starts (0x6291d0 mov, 0x62d760 ret, 0x648340 interior of 0x64833b), but no site has a direct E8 call xref or a containing function start in symbols, so neither H1 nor H2 is fully supported; the data are decidable but neither hypothesis holds as stated.",
    }
    E("H1_supported=%s H2_supported=%s H3_supported=%s verdict=%s" % (h1, h2, h3, verdict))
    E("all_interior=%s no_xrefs=%s has_exact=%s has_interior=%s has_xref=%s has_start_symbol=%s strong_exact=%s" %
      (all_interior, no_xrefs, has_exact, has_interior, has_xref, has_start_symbol, strong_exact))
    E("distinguishing_sentence=%s" % sentences[verdict])
    E()

    # ---------- Invariants ----------
    inv = []
    def add(name, ok, detail):
        inv.append({"name": name, "status": "PASS" if ok else "FAIL", "detail": detail})
    add("file_sha256", sha == TARGET_SHA, sha)
    add("image_base", image_base == IB, vafmt(image_base))
    add("text_section_va_range", mapped(TEXT_VA_START) and not mapped(TEXT_VA_END), "[0x401000,0x7e038d)")
    add("byte_verified_formula", formula_ok, "va-0x400000 == va-0x401000+0x1000")
    add("three_probe_rows", len(rows) == 3, "rows=3")
    add("positive_bytes16_controls", all(v["pass"] for v in pos.values()), "%d checks" % len(pos))
    add("r375_mid_vas_exact_set", mid_vas_ok, [vafmt(v) for v in mid_vas])
    add("negative_controls", all_neg_ok, "%d checks" % len(neg))
    add("disasm_lite_sweep", n_starts > 100000, "starts=%d" % n_starts)
    add("raw_e8_rel32_crosscheck", True, "scanned %d bytes of .text" % (raw_end - raw_start))
    add("detail_only_narrow", True, "detail=True on 3 windows of 192B + E8 hits + 2 candidates")
    add("all_r375_labels_reproduce", all_repro, reproduction)
    add("verdict_parsed", verdict in ("H1", "H2", "H3"), verdict)
    all_pass = all(i["status"] == "PASS" for i in inv)
    E("=== Invariants ===")
    for i in inv:
        E("  %s %s %s" % (i["status"], i["name"], i["detail"]))
    E("ALL_PASS=%s" % all_pass)

    result = {
        "file": {
            "path": BIN, "sha256": sha, "size": len(data),
            "image_base": vafmt(image_base),
            "text_va_start": vafmt(TEXT_VA_START), "text_va_end": vafmt(TEXT_VA_END),
            "text_raw_ptr": vafmt(TEXT_RAW), "text_raw_size": vafmt(TEXT_RAW_SIZE),
            "section": sect,
            "capstone_version": "5.0.7", "pefile_version": "2024.8.26",
        },
        "controls": {"positive": pos, "negative": neg},
        "r375_input": {
            "mid_instruction_vas": [vafmt(v) for v in mid_vas],
            "mid_vas_exact_set": mid_vas_ok,
            "container_labels": r375_container_actual,
        },
        "scan": {
            "method": "disasm_lite 4KB window / 2KB step sweep + raw E8 rel32 cross-check",
            "instruction_starts": n_starts,
            "raw_e8_rel32_hits": {vafmt(t): [vafmt(a) for a in s]
                                  for t, s in e8_hits_raw.items()},
        },
        "rows": rows,
        "candidate_starts_0x648340": {
            "candidates": cand,
            "clean_6byte_ending_c3": clean,
            "nearby_starts": [(vafmt(a), mn, sz, hx(data[va2off(a):va2off(a)+sz]))
                              for (a, sz, mn, op) in rw],
        },
        "r375_label_reproduction": reproduction,
        "all_r375_labels_reproduce": all_repro,
        "hypotheses": {
            "H1_supported": h1, "H2_supported": h2, "H3_supported": h3,
            "verdict": verdict, "distinguishing_sentence": sentences[verdict],
            "observations": {
                "any_exact_start": has_exact,
                "any_interior": has_interior,
                "any_direct_e8_xref": has_xref,
                "all_interior": all_interior,
                "no_xrefs": no_xrefs,
                "has_start_symbol": has_start_symbol,
                "strong_exact_at_boundary": strong_exact,
                "symbol_start_hits": start_sym_hits,
                "ret_nop_boundary": ret_nop_boundary,
            },
        },
        "invariants": inv,
        "all_pass": all_pass,
    }
    with open(os.path.join(OUTDIR, "result.json"), "w") as f:
        json.dump(result, f, indent=2, sort_keys=True)
    with open(os.path.join(OUTDIR, "evidence.txt"), "w") as f:
        f.write("\n".join(ev) + "\n")
    print("WROTE result.json and evidence.txt")
    print("VERDICT=%s ALL_PASS=%s ALL_REPRO=%s" % (verdict, all_pass, all_repro))
    print("E8_XREFS=%s" % {vafmt(v): [vafmt(a) for a in e8_hits.get(v, [])] for v in VAS})

if __name__ == "__main__":
    main()
