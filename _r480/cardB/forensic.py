#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S480-R480-B2 single-run static forensic for LoadLibraryA / GetModuleFileNameA.

Runs only on t628 against ra2bench/gamemd.exe. No process is started, no
whole-.text detail disassembly is retained. Raw byte scans do the wide search;
capstone detail decoding is applied only to individual hit addresses.

Outputs evidence.json and summary.md next to this script and prints a complete
digest (incl. sha256, size, line counts) to stdout.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from collections import defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_EAX

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.normpath(os.path.join(HERE, "..", "..", "ra2bench", "gamemd.exe"))
OUT_JSON = os.path.join(HERE, "evidence.json")
OUT_MD = os.path.join(HERE, "summary.md")

TARGET_EXPECT = {"LoadLibraryA": (84, 0x1C2), "GetModuleFileNameA": (54, 0x124)}
TARGETS = tuple(TARGET_EXPECT)
POS_CTRL = "HeapFree"
GPA = "GetProcAddress"
# Dispatch-card spelling vs. R479 cardA verified site (kept separate on purpose).
R479_CARD = (0x48DD7A, 0x48ECEA, 0x6BC391, 0x7CEB14)
R479_VERIFIED = (0x48DD7A, 0x4AECEA, 0x6BC391, 0x7CEB14)
ALL_R479 = sorted(set(R479_CARD) | set(R479_VERIFIED))
BOUNDARY_MNEMONICS = ("ret", "retf", "int3", "hlt")


def hx(x):
    return "0x%x" % x if isinstance(x, int) else str(x)


def ins_text(ins):
    return (ins.mnemonic + " " + ins.op_str).strip()


def read_bytes(pe, va, n):
    return bytes(pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, n))


def get_text(pe):
    for s in pe.sections:
        if s.Name.rstrip(b"\0") == b".text":
            return s
    raise RuntimeError(".text not found")


def kernel_imports(pe):
    ib = pe.OPTIONAL_HEADER.ImageBase
    rows = []
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        dll = d.dll.decode("ascii", "replace")
        if dll.lower() != "kernel32.dll":
            continue
        for idx, imp in enumerate(d.imports):
            nm = imp.name.decode("ascii", "replace") if imp.name else None
            rows.append({
                "idx": idx, "dll": dll, "name": nm,
                "hint": imp.hint if nm else None,
                "iat_va": imp.address, "iat_rva": imp.address - ib,
                "oft_rva": imp.thunk_rva,
                "hint_name_rva": imp.hint_name_table_rva,
                "name_offset": imp.name_offset,
            })
    return rows


def thunk_info(pe, row):
    """pefile name_offset points AFTER the 2-byte hint; hint_name_table_rva points at it."""
    noff = row["name_offset"]
    hn_rva = row["hint_name_rva"]
    if noff is None or hn_rva is None:
        raise RuntimeError("thunk offsets missing for %s" % row["name"])
    hn_off = pe.get_offset_from_rva(hn_rva)
    raw16 = bytes(pe.__data__[hn_off:hn_off + 16])
    hint = struct.unpack_from("<H", raw16, 0)[0]
    full = bytes(pe.__data__[hn_off + 2:hn_off + 2 + 512])
    name = full.split(b"\0", 1)[0].decode("ascii", "replace")
    if noff != hn_off + 2:
        raise RuntimeError("name_offset mismatch for %s: noff=%s hn_off+2=%s" % (
            row["name"], hx(noff), hx(hn_off + 2)))
    oft_off = pe.get_offset_from_rva(row["oft_rva"])
    iat_off = pe.get_offset_from_rva(row["iat_rva"])
    oft_raw = bytes(pe.__data__[oft_off:oft_off + 4])
    iat_raw = bytes(pe.__data__[iat_off:iat_off + 4])
    return {
        "hint_name_entry_rva": hn_rva,
        "name_offset": noff,
        "thunk_16b": raw16.hex(),
        "hint_from_thunk": hint,
        "name_from_thunk": name,
        "oft_entry_rva": row["oft_rva"],
        "oft_entry_raw_4": oft_raw.hex(),
        "oft_entry_value": struct.unpack("<I", oft_raw)[0],
        "iat_raw_4": iat_raw.hex(),
        "iat_bound_value": struct.unpack("<I", iat_raw)[0],
    }


def scan_iat(pe, text, iat_va):
    """Raw scan of .text for ff15/ff25 with absolute disp32 == IAT VA.

    In x86-32, mod=00 rm=101 has no SIB/EIP base: disp32 is the absolute VA.
    Four negative controls are scanned together with the real anchor.
    """
    ib = pe.OPTIONAL_HEADER.ImageBase
    n = min(text.Misc_VirtualSize, text.SizeOfRawData)
    buf = bytes(pe.__data__[text.PointerToRawData:text.PointerToRawData + n])
    base = ib + text.VirtualAddress
    labels = {
        "real": {iat_va},
        "off_by_one": {(iat_va + 1) & 0xFFFFFFFF},
        "off_by_two": {(iat_va + 2) & 0xFFFFFFFF},
        "lastbyte01": {(iat_va & 0xFFFFFF00) | 0x01},
        "deadbeef": {0xDEADBEEF},
    }
    out = {k: {"ff15": [], "ff25": []} for k in labels}
    bad_modrm = []
    for i in range(len(buf) - 5):
        if buf[i] != 0xFF:
            continue
        modrm = buf[i + 1]
        disp = struct.unpack_from("<I", buf, i + 2)[0]
        va = base + i
        if modrm in (0x15, 0x25):
            op = "ff15" if modrm == 0x15 else "ff25"
            rec = {"va": hx(va), "file_off": text.PointerToRawData + i,
                   "raw6": buf[i:i + 6].hex(), "disp32": hx(disp)}
            for lab, vals in labels.items():
                if disp in vals:
                    out[lab][op].append(rec)
        elif modrm in (0x14, 0x16):
            bad_modrm.append({"va": hx(va), "raw6": buf[i:i + 6].hex()})
    out["bad_modrm_count"] = len(bad_modrm)
    out["bad_modrm_sample"] = bad_modrm[:5]
    out["scanned_bytes"] = n
    out["text_va_range"] = [hx(base), hx(base + n)]
    return out


def operand_targets(ins):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            out.append(op.mem.disp & 0xFFFFFFFF)
        elif op.type == X86_OP_IMM:
            out.append(op.imm & 0xFFFFFFFF)
    return out


def decode_context(pe, va, md, expected_iat=None, max_back=64, tail=112,
                   need_before=3, need_after=5):
    """Try several 32-bit linear-sweep alignments; keep one that lands on va."""
    cands = []
    exact = read_bytes(pe, va, 6)
    for back in range(1, max_back + 1):
        raw = read_bytes(pe, va - back, back + tail)
        if len(raw) < back + 6:
            continue
        insns = list(md.disasm(raw, va - back))
        pos = next((i for i, x in enumerate(insns) if x.address == va), None)
        if pos is None:
            continue
        at = insns[pos]
        if bytes(at.bytes[:6]) != exact:
            continue
        if expected_iat is not None:
            if at.mnemonic not in ("call", "jmp"):
                continue
            if expected_iat not in operand_targets(at):
                continue
        cands.append((pos, back, insns))
    if not cands:
        return None
    pos, back, insns = max(cands, key=lambda c: (min(c[0], need_before), -c[1]))
    before = insns[:pos]
    at = insns[pos]
    after_all = insns[pos + 1:]
    before3 = before[-need_before:]
    after5 = after_all[:need_after]

    args = []
    for x in before[-10:]:
        t = ins_text(x)
        if x.mnemonic == "push" or (x.mnemonic == "mov" and
                                    re.match(r"^(e?[abcd]x|e?[sd]i|e?bp)\b", x.op_str)):
            args.append({"va": hx(x.address), "text": t})

    eax_use = None
    for x in after_all[:40]:
        regs = set(x.regs_read) if hasattr(x, "regs_read") else set()
        if X86_REG_EAX in regs or re.search(r"\beax\b", x.op_str, re.I):
            eax_use = {"va": hx(x.address), "text": ins_text(x)}
            break

    window_iat_refs = sorted({t for x in insns for t in operand_targets(x)})
    chain_markers = []
    for x in after_all[:20]:
        if x.mnemonic in ("call", "jmp") and re.search(r"\beax\b", x.op_str, re.I):
            chain_markers.append({"va": hx(x.address), "text": ins_text(x)})

    targets = operand_targets(at)
    return {
        "va": hx(va),
        "alignment_back": back,
        "before_count": len(before),
        "before_3": [{"va": hx(x.address), "bytes": x.bytes.hex(), "text": ins_text(x)}
                     for x in before3],
        "at": {"va": hx(at.address), "bytes": at.bytes.hex(), "text": ins_text(at),
               "mnemonic": at.mnemonic, "op_str": at.op_str, "targets": [hx(t) for t in targets]},
        "after_5": [{"va": hx(x.address), "bytes": x.bytes.hex(), "text": ins_text(x)}
                    for x in after5],
        "argument_setup_candidates": args,
        "eax_first_use": eax_use,
        "target_iat_match": bool(expected_iat is not None and expected_iat in targets),
        "window_iat_refs": [hx(t) for t in window_iat_refs],
        "dynamic_eax_markers": chain_markers,
    }


def pair_analysis(pe, site, other, md):
    """Pairwise distance + ret/int3 boundary evidence + same-function verdict."""
    lo, hi = sorted((site, other))
    span = hi - lo
    res = {
        "site": hx(site), "r479": hx(other),
        "signed_distance": other - site, "abs_distance": span,
    }
    buf = read_bytes(pe, lo, span + 1)
    raw_c3 = buf.count(b"\xc3")
    raw_cc = buf.count(b"\xcc")
    res["raw_c3_count_between"] = raw_c3
    res["raw_cc_count_between"] = raw_cc

    if span <= 0x400:
        votes = defaultdict(int)
        both = 0
        aligns = 0
        for back in range(1, 17):
            start = lo - back
            raw = read_bytes(pe, start, (hi - start) + 16)
            if len(raw) < (hi - start) + 2:
                continue
            insns = list(md.disasm(raw, start))
            addrs = {x.address for x in insns}
            aligns += 1
            if site in addrs and other in addrs:
                both += 1
            for x in insns:
                if lo < x.address < hi and x.mnemonic in BOUNDARY_MNEMONICS:
                    votes[x.address] += 1
        verified = sorted([(va, c) for va, c in votes.items() if c >= 2])
        res["alignments_tested"] = aligns
        res["alignments_with_both_instructions"] = both
        res["verified_boundaries"] = [
            {"va": hx(va), "votes": c, "bytes": read_bytes(pe, va, 2).hex()}
            for va, c in verified]
        if verified:
            res["crosses_ret_or_int3"] = True
            res["same_function_verdict"] = "DIFFERENT_FUNCTION"
        elif both >= 2:
            res["crosses_ret_or_int3"] = False
            res["same_function_verdict"] = "SAME_FUNCTION"
        else:
            res["crosses_ret_or_int3"] = None
            res["same_function_verdict"] = "INDETERMINATE"
    else:
        cands = [i for i, b in enumerate(buf) if b in (0xC3, 0xCC)]
        step = max(1, len(cands) // 8)
        sample = []
        for off in cands[::step][:8]:
            va = lo + off
            votes = 0
            for back in range(1, 9):
                raw = read_bytes(pe, va - back, back + 8)
                for x in md.disasm(raw, va - back):
                    if x.address == va and x.mnemonic in BOUNDARY_MNEMONICS:
                        votes += 1
                        break
            if votes >= 2:
                sample.append({"va": hx(va), "votes": votes,
                               "bytes": read_bytes(pe, va, 2).hex()})
        res["verified_boundary_sample"] = sample
        if sample:
            res["crosses_ret_or_int3"] = True
            res["same_function_verdict"] = "DIFFERENT_FUNCTION"
        else:
            res["crosses_ret_or_int3"] = None
            res["same_function_verdict"] = "INDETERMINATE_DISTANT"
    return res


def e8_inbound(pe, text, targets):
    ib = pe.OPTIONAL_HEADER.ImageBase
    n = min(text.Misc_VirtualSize, text.SizeOfRawData)
    buf = bytes(pe.__data__[text.PointerToRawData:text.PointerToRawData + n])
    base = ib + text.VirtualAddress
    md = Cs(CS_ARCH_X86, CS_MODE_32)  # lite: no detail
    found = defaultdict(list)
    tset = set(targets)
    for i in range(len(buf) - 4):
        if buf[i] != 0xE8:
            continue
        rel = struct.unpack_from("<i", buf, i + 1)[0]
        src = base + i
        dst = (src + 5 + rel) & 0xFFFFFFFF
        if dst not in tset:
            continue
        ins = next(md.disasm(read_bytes(pe, src, 5), src), None)
        if ins and ins.mnemonic == "call":
            found[dst].append({"src": hx(src), "bytes": read_bytes(pe, src, 5).hex(),
                               "insn": ins_text(ins)})
    return {hx(k): v for k, v in sorted(found.items())}


def main():
    pe = pefile.PE(EXE, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    text = get_text(pe)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    file_size = os.path.getsize(EXE)
    sha256 = hashlib.sha256(open(EXE, "rb").read()).hexdigest()

    rows = kernel_imports(pe)
    by_name = defaultdict(list)
    for r in rows:
        by_name[r["name"]].append(r)
    for name, (idx, hint) in TARGET_EXPECT.items():
        got = by_name.get(name, [])
        if len(got) != 1 or got[0]["idx"] != idx or got[0]["hint"] != hint:
            raise RuntimeError("unexpected import %s: %r" % (name, got))
    for name in (GPA, POS_CTRL):
        if len(by_name.get(name, [])) != 1:
            raise RuntimeError("unexpected import count for %s" % name)

    imps = {n: by_name[n][0] for n in TARGETS}
    gp = by_name[GPA][0]
    pc = by_name[POS_CTRL][0]
    iat_va = {n: imps[n]["iat_va"] for n in TARGETS}
    gp_iat = gp["iat_va"]
    pc_iat = pc["iat_va"]

    thunks = {n: thunk_info(pe, imps[n]) for n in TARGETS}
    thunks[POS_CTRL] = thunk_info(pe, pc)

    scans = {n: scan_iat(pe, text, iat_va[n]) for n in TARGETS}
    scans[POS_CTRL] = scan_iat(pe, text, pc_iat)
    scans[GPA] = scan_iat(pe, text, gp_iat)

    # Detail decode: every real anchor hit (targets, positive control) + R479 sites.
    detail = {}
    all_hit_vas = []
    for name in TARGETS:
        iat = iat_va[name]
        for op in ("ff15", "ff25"):
            for h in scans[name]["real"][op]:
                va = int(h["va"], 16)
                d = decode_context(pe, va, md, expected_iat=iat)
                detail["%s@%s" % (name, hx(va))] = d
                all_hit_vas.append(va)
    for h in scans[POS_CTRL]["real"]["ff15"] + scans[POS_CTRL]["real"]["ff25"]:
        va = int(h["va"], 16)
        detail["%s@%s" % (POS_CTRL, hx(va))] = decode_context(pe, va, md, expected_iat=pc_iat)
        all_hit_vas.append(va)

    r479_bytes = {}
    for va in ALL_R479:
        r479_bytes[hx(va)] = read_bytes(pe, va, 6).hex()

    r479_detail = {}
    for va in ALL_R479:
        d = decode_context(pe, va, md, expected_iat=gp_iat)
        r479_detail[hx(va)] = d
        all_hit_vas.append(va)

    pairs = []
    for name in TARGETS:
        for op in ("ff15", "ff25"):
            for h in scans[name]["real"][op]:
                va = int(h["va"], 16)
                for r in R479_VERIFIED:
                    pairs.append(pair_analysis(pe, va, r, md))
                for r in R479_CARD:
                    if r not in R479_VERIFIED:
                        pairs.append(pair_analysis(pe, va, r, md))

    e8 = e8_inbound(pe, text, sorted(set(all_hit_vas)))

    card_site = 0x48ECEA
    verified_site = 0x4AECEA
    gp_pat = ("ff15" + struct.pack("<I", gp_iat).hex())
    discrepancy = {
        "card_site": hx(card_site), "card_site_bytes": r479_bytes[hx(card_site)],
        "verified_site": hx(verified_site), "verified_site_bytes": r479_bytes[hx(verified_site)],
        "expected_pattern": gp_pat,
        "card_site_matches_pattern": r479_bytes[hx(card_site)] == gp_pat,
        "verified_site_matches_pattern": r479_bytes[hx(verified_site)] == gp_pat,
        "note": "B2 card writes 0x48ECEA; R479 cardA verified GetProcAddress site is 0x4AECEA. "
                "Both were checked; pairwise table uses the verified set and also lists the card site.",
    }

    neg = {}
    for name in TARGETS + (POS_CTRL,):
        s = scans[name]
        neg[name] = {
            "iat_va": hx(iat_va.get(name, pc_iat)),
            "real_ff15": len(s["real"]["ff15"]),
            "real_ff25": len(s["real"]["ff25"]),
            "off_by_one_any": len(s["off_by_one"]["ff15"]) + len(s["off_by_one"]["ff25"]),
            "off_by_two_any": len(s["off_by_two"]["ff15"]) + len(s["off_by_two"]["ff25"]),
            "lastbyte01_any": len(s["lastbyte01"]["ff15"]) + len(s["lastbyte01"]["ff25"]),
            "deadbeef_any": len(s["deadbeef"]["ff15"]) + len(s["deadbeef"]["ff25"]),
            "bad_modrm_count": s["bad_modrm_count"],
        }

    same_fn_pairs = [p for p in pairs if p["same_function_verdict"] == "SAME_FUNCTION"]
    diff_pairs = [p for p in pairs if p["same_function_verdict"] == "DIFFERENT_FUNCTION"]
    chain_markers = []
    for k, d in list(detail.items()) + list(r479_detail.items()):
        if d:
            for m in d["dynamic_eax_markers"]:
                chain_markers.append({"site": k, **m})
    e8_links = []
    for dst, srcs in e8.items():
        for s in srcs:
            e8_links.append({"src": s["src"], "dst": dst})

    h2_sites = [{"api": n, "va": h["va"], "op": op}
                for n in TARGETS for op in ("ff15", "ff25")
                for h in scans[n]["real"][op] if op == "ff15"]
    h3_verdict = ("SUPPORTED_SAME_FUNCTION" if same_fn_pairs else
                  "SUPPORTED_E8_LINK" if e8_links else
                  "NOT_SUPPORTED" if diff_pairs else "INDETERMINATE")
    hypotheses = {
        "H2_real_ff15_call_site": {
            "verdict": "SUPPORTED" if h2_sites else "NOT_SUPPORTED", "sites": h2_sites},
        "H3_same_function_or_chain_as_R479": {
            "verdict": h3_verdict,
            "same_function_pairs": same_fn_pairs,
            "different_function_pair_count": len(diff_pairs),
            "e8_inbound_links": e8_links,
            "dynamic_eax_chain_markers": chain_markers,
        },
        "H4_only_ff25_tailcall_or_import_only": {
            "verdict": "NOT_SUPPORTED" if h2_sites else
                       ("SUPPORTED" if any(scans[n]["real"]["ff25"] for n in TARGETS)
                        else "SUPPORTED_IMPORT_ONLY")},
    }

    evidence = {
        "case": "S480-R480-B2",
        "exe": EXE,
        "exe_sha256": sha256,
        "exe_size": file_size,
        "image_base": ib,
        "text": {"rva": text.VirtualAddress, "va": ib + text.VirtualAddress,
                 "virtual_size": text.Misc_VirtualSize, "raw_ptr": text.PointerToRawData,
                 "raw_size": text.SizeOfRawData,
                 "va_end_virtual": ib + text.VirtualAddress + text.Misc_VirtualSize},
        "imports": {"targets": [imps[n] for n in TARGETS],
                    "getprocaddress": gp, "positive_control": pc,
                    "kernel32_import_count": len(rows)},
        "thunks": thunks,
        "scans": scans,
        "controls": {
            "negative_control_group": neg,
            "positive_control": {
                "api": POS_CTRL, "iat_va": hx(pc_iat),
                "real_ff15": len(scans[POS_CTRL]["real"]["ff15"]),
                "real_ff25": len(scans[POS_CTRL]["real"]["ff25"]),
                "off_by_one_any": neg[POS_CTRL]["off_by_one_any"],
                "off_by_two_any": neg[POS_CTRL]["off_by_two_any"],
                "lastbyte01_any": neg[POS_CTRL]["lastbyte01_any"],
                "deadbeef_any": neg[POS_CTRL]["deadbeef_any"],
                "expect_real_ff15_gt_zero": True,
            },
        },
        "detail": detail,
        "r479_byte_check": r479_bytes,
        "r479_card_vs_verified": discrepancy,
        "r479_detail": r479_detail,
        "pairwise": pairs,
        "e8_inbound": e8,
        "hypotheses": hypotheses,
        "tool_versions": {"pefile": pefile.__version__, "capstone": __import__("capstone").__version__},
    }

    selftest = {
        "sha256_64hex": len(sha256) == 64,
        "size_positive": file_size > 0,
        "idx_loadlibrary_84": imps["LoadLibraryA"]["idx"] == 84,
        "idx_getmodulefilename_54": imps["GetModuleFileNameA"]["idx"] == 54,
        "hint_loadlibrary_1c2": imps["LoadLibraryA"]["hint"] == 0x1C2,
        "hint_getmodulefilename_124": imps["GetModuleFileNameA"]["hint"] == 0x124,
        "hint_getprocaddress_13e": gp["hint"] == 0x13E,
        "iat_above_imagebase": all(imps[n]["iat_va"] > ib for n in TARGETS),
        "thunk_hint_and_name": all(
            thunks[n]["hint_from_thunk"] == imps[n]["hint"] and
            thunks[n]["name_from_thunk"] == n for n in TARGETS),
        "negative_controls_all_zero": all(
            neg[n]["off_by_one_any"] == 0 and neg[n]["off_by_two_any"] == 0 and
            neg[n]["lastbyte01_any"] == 0 and neg[n]["deadbeef_any"] == 0
            for n in TARGETS + (POS_CTRL,)),
        "heapfree_positive_nonzero": neg[POS_CTRL]["real_ff15"] > 0,
        "all_real_hits_detail_decode": all(
            detail.get("%s@%s" % (n, h["va"])) is not None and
            detail["%s@%s" % (n, h["va"])]["target_iat_match"]
            for n in TARGETS for op in ("ff15", "ff25")
            for h in scans[n]["real"][op]),
        "r479_verified_sites_in_text": all(
            ib + text.VirtualAddress <= r < ib + text.VirtualAddress + text.Misc_VirtualSize
            for r in R479_VERIFIED),
        "r479_verified_site_bytes_match": all(
            r479_bytes[hx(r)] == gp_pat for r in R479_VERIFIED if r != 0x6BC391),
        "pairwise_covers_all_target_sites_x_r479": len(pairs) ==
            sum(len(scans[n]["real"]["ff15"]) + len(scans[n]["real"]["ff25"])
                for n in TARGETS) * (len(R479_VERIFIED) + 1),
    }
    evidence["selftest"] = selftest
    evidence["all_selftest_pass"] = all(selftest.values())

    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)
    write_summary(evidence)
    digest(evidence)


def write_summary(ev):
    L = []
    a = L.append
    t = ev["text"]
    a("# S480-R480-B2 · LoadLibraryA / GetModuleFileNameA 一次取证收敛")
    a("")
    a("- EXE: `%s`" % ev["exe"])
    a("- SHA256: `%s`" % ev["exe_sha256"])
    a("- Size: `%d` bytes; ImageBase: `%s`" % (ev["exe_size"], hx(ev["image_base"])))
    a("- .text VA: `%s` .. `%s` (virtual `%s`, raw `%s`@`%s`)" % (
        hx(t["va"]), hx(t["va_end_virtual"]), hx(t["virtual_size"]),
        hx(t["raw_size"]), hx(t["raw_ptr"])))
    a("- 工具: pefile `%s`, capstone `%s`" % (
        ev["tool_versions"]["pefile"], ev["tool_versions"]["capstone"]))
    a("")
    a("## 1. PE import 独立推导")
    a("")
    a("| API | idx | hint | IAT VA | hint/name RVA | thunk 16B | OFT raw4 | IAT raw4 |")
    a("|---|---|---|---|---|---|---|---|")
    for n in TARGETS:
        r = next(x for x in ev["imports"]["targets"] if x["name"] == n)
        k = ev["thunks"][n]
        a("| %s | %d | %s | %s | %s | `%s` | `%s` | `%s` |" % (
            n, r["idx"], hx(r["hint"]), hx(r["iat_va"]), hx(r["hint_name_rva"]),
            k["thunk_16b"], k["oft_entry_raw_4"], k["iat_raw_4"]))
        a("  - thunk 解码: hint=%s, name=`%s`, name_offset=%s" % (
            hx(k["hint_from_thunk"]), k["name_from_thunk"], hx(k["name_offset"])))
    gp = ev["imports"]["getprocaddress"]
    pc = ev["imports"]["positive_control"]
    a("")
    a("- GetProcAddress: idx=%d hint=%s IAT=%s" % (gp["idx"], hx(gp["hint"]), hx(gp["iat_va"])))
    a("- HeapFree (正控): idx=%d hint=%s IAT=%s" % (pc["idx"], hx(pc["hint"]), hx(pc["iat_va"])))
    a("- KERNEL32.dll 导入总数: %d" % ev["imports"]["kernel32_import_count"])
    a("")
    a("## 2. ff15 / ff25 裸锚与正反控")
    a("")
    a("| API | IAT | ff15 真实 | ff25 真实 | 错锚+1 | 错锚+2 | 末字节01 | deadbeef | bad_modrm |")
    a("|---|---|---|---|---|---|---|---|---|")
    for n in TARGETS + (POS_CTRL,):
        c = ev["controls"]["negative_control_group"][n]
        a("| %s | %s | %d | %d | %d | %d | %d | %d | %d |" % (
            n, c["iat_va"], c["real_ff15"], c["real_ff25"], c["off_by_one_any"],
            c["off_by_two_any"], c["lastbyte01_any"], c["deadbeef_any"], c["bad_modrm_count"]))
    a("")
    for n in TARGETS + (POS_CTRL,):
        s = ev["scans"][n]
        a("- **%s** ff15: %s" % (n, ",".join(hx(int(h["va"], 16)) for h in s["real"]["ff15"]) or "0"))
        a("- **%s** ff25: %s" % (n, ",".join(hx(int(h["va"], 16)) for h in s["real"]["ff25"]) or "0"))
    a("")
    a("- 反控判据: 错锚+1/+2、末字节01、deadbeef 全为 0；HeapFree 正控 ff15=%d > 0 → %s" % (
        ev["controls"]["positive_control"]["real_ff15"],
        "PASS" if ev["selftest"]["negative_controls_all_zero"] and
        ev["selftest"]["heapfree_positive_nonzero"] else "FAIL"))
    a("")
    a("## 3. 单站点 detail 解码（前3条 / 命中 / 后5条）")
    a("")
    for key, d in ev["detail"].items():
        if d is None:
            a("### %s — 解码失败" % key)
            continue
        a("### %s" % key)
        a("- 命中: `%s` @ `%s`，对齐回退 back=%d，IAT 匹配=%s" % (
            d["at"]["text"], d["at"]["bytes"], d["alignment_back"], d["target_iat_match"]))
        for x in d["before_3"]:
            a("  - before `%s`: `%s`" % (x["va"], x["text"]))
        for x in d["after_5"]:
            a("  - after  `%s`: `%s`" % (x["va"], x["text"]))
        a("- 参数来源: %s" % (", ".join("%s `%s`" % (x["va"], x["text"])
                                    for x in d["argument_setup_candidates"]) or "无"))
        a("- EAX 首次消费: %s" % (
            "%s `%s`" % (d["eax_first_use"]["va"], d["eax_first_use"]["text"])
            if d["eax_first_use"] else "后 5 条内无"))
        a("- 窗口内 IAT 引用: %s；动态 EAX 标记: %s" % (
            ",".join(d["window_iat_refs"]) or "无",
            ", ".join("%s `%s`" % (m["va"], m["text"]) for m in d["dynamic_eax_markers"]) or "无"))
        a("")
    a("## 4. R479 站点字节核验与调度卡地址差异")
    a("")
    dd = ev["r479_card_vs_verified"]
    a("| 地址 | 6B | 与 GetProcAddress ff15 模式一致 |")
    a("|---|---|---|")
    for va, b in ev["r479_byte_check"].items():
        a("| %s | `%s` | %s |" % (va, b, "是" if b == dd["expected_pattern"] else "否"))
    a("")
    a("- 调度卡写 `%s`（字节 `%s`，匹配=%s）；R479 cardA 实测 `%s`（字节 `%s`，匹配=%s）。" % (
        dd["card_site"], dd["card_site_bytes"], dd["card_site_matches_pattern"],
        dd["verified_site"], dd["verified_site_bytes"], dd["verified_site_matches_pattern"]))
    a("- %s" % dd["note"])
    a("")
    a("## 5. 与 R479 逐对同函数性（距离 / ret-int3 边界 / 判定）")
    a("")
    a("| 目标站点 | R479 | 有符号距离 | 绝对距离 | 跨 ret/int3 | 对齐命中 | 同函数判定 | 已核验边界 |")
    a("|---|---|---|---|---|---|---|---|")
    for p in ev["pairwise"]:
        b = p.get("verified_boundaries", p.get("verified_boundary_sample", []))
        a("| %s | %s | %+d | %d | %s | %s | %s | %s |" % (
            p["site"], p["r479"], p["signed_distance"], p["abs_distance"],
            p["crosses_ret_or_int3"], p.get("alignments_with_both_instructions", "-"),
            p["same_function_verdict"],
            ",".join("%s(%dv)" % (x["va"], x["votes"]) for x in b) or "无"))
    a("")
    a("- E8 直接入站到任一命中站点: %s" % (
        ",".join("%s→%s" % (x["src"], x["dst"]) for x in ev["hypotheses"]["H3_same_function_or_chain_as_R479"]["e8_inbound_links"])
        or "无"))
    a("- 动态 EAX 解析标记: %d 条" % len(ev["hypotheses"]["H3_same_function_or_chain_as_R479"]["dynamic_eax_chain_markers"]))
    a("")
    a("## 6. 判定")
    a("")
    h2 = ev["hypotheses"]["H2_real_ff15_call_site"]
    h3 = ev["hypotheses"]["H3_same_function_or_chain_as_R479"]
    h4 = ev["hypotheses"]["H4_only_ff25_tailcall_or_import_only"]
    a("- **H2 真实 ff15 call 站点**: **%s** — %d 处：%s" % (
        h2["verdict"], len(h2["sites"]),
        ", ".join("%s@%s" % (x["api"], x["va"]) for x in h2["sites"]) or "无"))
    a("- **H3 与 R479 同函数/同链**: **%s** — 同函数对 %d，异函数对 %d，E8 链接 %d" % (
        h3["verdict"], len(h3["same_function_pairs"]),
        h3["different_function_pair_count"], len(h3["e8_inbound_links"])))
    a("- **H4 仅 ff25 尾调/仅导入**: **%s**" % h4["verdict"])
    a("")
    a("- 稳定性保留: 函数入口/E8 入站层面证据不足的对一律写 INDETERMINATE，不凭地址接近臆断。")
    a("")
    a("## 7. 自测")
    a("")
    a("```json")
    a(json.dumps(ev["selftest"], ensure_ascii=False, indent=2))
    a("```")
    a("")
    a("- ALL_SELFTEST_PASS = %s" % ev["all_selftest_pass"])
    a("- 复算: `cd /home/t628/projects/ra2-campaign-forge/_r480/cardB && python3 forensic.py`")
    a("- 详见 `evidence.json`。")
    with open(OUT_MD, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


def digest(ev):
    print("=== S480-R480-B2 FORENSIC DIGEST ===")
    print("EXE", ev["exe"], "sha256", ev["exe_sha256"], "size", ev["exe_size"])
    print("IMAGEBASE", hx(ev["image_base"]), "TEXT", hx(ev["text"]["va"]), "..",
          hx(ev["text"]["va_end_virtual"]))
    for n in TARGETS:
        r = next(x for x in ev["imports"]["targets"] if x["name"] == n)
        k = ev["thunks"][n]
        print("IMPORT", n, "idx", r["idx"], "hint", hx(r["hint"]), "IAT", hx(r["iat_va"]),
              "thunk16", k["thunk_16b"], "name", k["name_from_thunk"])
    for n in TARGETS + (POS_CTRL, GPA):
        s = ev["scans"][n]
        print("SCAN", n, "ff15", [h["va"] for h in s["real"]["ff15"]],
              "ff25", [h["va"] for h in s["real"]["ff25"]],
              "neg", {k: len(s[k]["ff15"]) + len(s[k]["ff25"])
                      for k in ("off_by_one", "off_by_two", "lastbyte01", "deadbeef")})
    print("CONTROL", json.dumps(ev["controls"], ensure_ascii=False))
    for k, d in ev["detail"].items():
        print("DETAIL", k, "at", (d["at"]["text"] if d else None),
              "args", [x["text"] for x in d["argument_setup_candidates"]] if d else [],
              "eax", d["eax_first_use"] if d else None)
    print("R479_BYTES", json.dumps(ev["r479_byte_check"], ensure_ascii=False))
    print("R479_DISCREPANCY", json.dumps(ev["r479_card_vs_verified"], ensure_ascii=False))
    print("R479_DETAIL", json.dumps({k: (v["at"]["text"] if v else None)
                                     for k, v in ev["r479_detail"].items()}, ensure_ascii=False))
    print("PAIRWISE", json.dumps([{
        "site": p["site"], "r479": p["r479"], "d": p["signed_distance"],
        "cross": p["crosses_ret_or_int3"], "verdict": p["same_function_verdict"]}
        for p in ev["pairwise"]], ensure_ascii=False))
    print("E8_INBOUND", json.dumps(ev["e8_inbound"], ensure_ascii=False))
    print("HYPOTHESES", json.dumps(ev["hypotheses"], ensure_ascii=False))
    print("SELFTEST", json.dumps(ev["selftest"], ensure_ascii=False))
    print("ALL_SELFTEST_PASS", ev["all_selftest_pass"])
    for path in (OUT_JSON, OUT_MD):
        with open(path, "r", encoding="utf-8") as f:
            print("LINES", os.path.basename(path), sum(1 for _ in f))
    print("WROTE", OUT_JSON, OUT_MD)


if __name__ == "__main__":
    main()
