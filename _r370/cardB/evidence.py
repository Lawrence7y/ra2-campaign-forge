#!/usr/bin/env python3
"""R370 Card B: one bounded static pass over gamemd.exe .text.

No process launch. No whole-text detail disassembly.
Emits evidence.txt (all output once), result.json, SUMMARY_B.md.
"""
import hashlib
import json
import os
import re
from collections import Counter, defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
PRIOR = os.path.join(ROOT, "_r368/lead/lead_recompute.txt")
OUTDIR = os.path.join(ROOT, "_r370/cardB")
EVID = os.path.join(OUTDIR, "evidence.txt")
RESULT = os.path.join(OUTDIR, "result.json")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

EXE_SHA_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SYM_SHA_EXPECT = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
PRIOR_SHA_EXPECT = "01028d4251026894a879417aa4a69a43c4eb9ff795258290cda9e482c1aa70b5"
IMAGE_BASE = 0x400000
CONSUMER = 0x0040AFD0
SITES = [0x0040D1E3, 0x0040D2C3, 0x004E0BDC, 0x00693910]
RAW_E8_EXPECTED = [0x40d1e3, 0x40d2c3, 0x4e0bdc, 0x50feec, 0x5bea00,
                   0x693910, 0x69cca2, 0x6ac810, 0x6f257c, 0x7704b3, 0x77052e]
LITE_EXPECTED = 7
MAX_STEPS = 48
PROLOGUE_WINDOW = 64
RAW_DUMP = 64

OUT = []


def emit(s=""):
    OUT.append(str(s))


def hx(v):
    return "%08x" % (v & 0xFFFFFFFF)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def insn_text(insn):
    return "%s %s" % (insn.mnemonic, insn.op_str) if insn.op_str else insn.mnemonic


class PEView:
    def __init__(self, path):
        self.path = path
        self.pe = pefile.PE(path, fast_load=True)
        with open(path, "rb") as f:
            self.data = f.read()
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sections = []
        for s in self.pe.sections:
            name = s.Name.decode("ascii", "replace").rstrip("\x00")
            self.sections.append({
                "name": name,
                "va": self.image_base + s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "raw": s.PointerToRawData,
                "rawsize": s.SizeOfRawData,
            })
        self.text = next(s for s in self.sections if s["name"] == ".text")
        self.text_end = self.text["va"] + min(self.text["vsize"], self.text["rawsize"])

    def off(self, va):
        if not (self.text["va"] <= va < self.text_end):
            return None
        return self.text["raw"] + (va - self.text["va"])

    def read(self, va, n):
        o = self.off(va)
        if o is None:
            return b""
        return self.data[o:o + n]

    def secname(self, va):
        for s in self.sections:
            if s["va"] <= va < s["va"] + max(s["vsize"], s["rawsize"]):
                return s["name"]
        return None


def hexdump(view, start, n):
    b = view.read(start, n)
    rows = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        rows.append("0x%08x off=0x%06x  %s  %s" % (
            start + i, view.off(start + i),
            " ".join("%02x" % x for x in chunk),
            "".join(chr(x) if 32 <= x < 127 and x != 96 else "." for x in chunk)))
    return rows, b


def decode_from(view, md, start, steps):
    """Bounded linear decode from start, returning (insns, decoded_to_call_info)."""
    b = view.read(start, max(steps * 16, 512))
    insns = []
    hit = []
    try:
        for insn in md.disasm(b, start):
            insns.append(insn)
            if insn.mnemonic == "call" and insn.op_str == hex(CONSUMER):
                hit.append(insn)
            if len(insns) >= steps:
                break
    except Exception:
        pass
    return insns, hit


def find_anchors(view, site, sym_addresses):
    """Independent alignment anchors per the card rules.

    Rules (in priority order):
      A. symbols.json function start exactly at a preceding address (from address set)
      B. standard prologue 55 8bec / 53 / 81ec in the preceding 64 bytes at an
         offset that decodes cleanly (lite) to the site
      C. call/ret-aligned predecessor: a lite decode from a known call target or
         a ret boundary that lands exactly on the site
    Returns list of anchor dicts.
    """
    anchors = []
    lo = site - PROLOGUE_WINDOW
    exact_syms = [a for a in sym_addresses if lo <= a <= site]
    for a in sorted(exact_syms, reverse=True):
        anchors.append({"addr": a, "rule": "symbols.json function start",
                        "offset_from_site": site - a})

    # B: prologue bytes in preceding 64 bytes; require lite-decode from that
    # candidate reaching the site as an instruction boundary.
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    window = view.read(lo, PROLOGUE_WINDOW + 64)
    for i in range(len(window) - 4):
        cand = lo + i
        if window[i:i + 3] == b"\x55\x8b\xec":
            plen = 3
        elif window[i:i + 1] == b"\x53":
            plen = 1
        elif window[i:i + 3] == b"\x81\xec":
            plen = 3
        else:
            continue
        # decode from cand; check whether site is an instruction boundary
        b2 = view.read(cand, site - cand + 16)
        try:
            cur = cand
            ok = False
            for insn in md.disasm(b2, cand):
                if cur == site:
                    ok = True
                    break
                cur = insn.address + insn.size
                if cur > site:
                    break
        except Exception:
            ok = False
        if ok:
            anchors.append({"addr": cand, "rule": "standard prologue (lite-decode boundary)",
                            "bytes": window[i:i + plen].hex(),
                            "offset_from_site": site - cand})

    # C: call/ret-aligned predecessor: any start in preceding 64 bytes where a
    # lite decode reaches the site, and whose immediately preceding decoded
    # instruction is a call or ret, or whose start follows a ret/call target.
    # Also include: decode from (site-64..site) where a decoded call lands on site.
    for a in range(lo, site):
        b2 = view.read(a, site - a + 16)
        prev = None
        try:
            cur = a
            ok = False
            for insn in md.disasm(b2, a):
                if cur == site:
                    ok = True
                    break
                prev = insn
                cur = insn.address + insn.size
                if cur > site:
                    break
        except Exception:
            ok = False
        if ok and prev is not None and (prev.mnemonic in ("call", "ret", "retf")):
            anchors.append({"addr": a, "rule": "call/ret-aligned predecessor",
                            "prev_insn": "%s %s @0x%x" % (prev.mnemonic, prev.op_str, prev.address),
                            "offset_from_site": site - a})
    return anchors


def stack_args(insns, call_insn):
    """Track push/mov [esp] writes preceding the call."""
    pushes = []
    movs = []
    for insn in insns:
        if insn.address >= call_insn.address:
            break
        if insn.mnemonic == "push":
            pushes.append((hx(insn.address), insn.op_str))
        elif insn.mnemonic == "mov" and insn.op_str.startswith("dword ptr [esp"):
            movs.append((hx(insn.address), insn.op_str))
    return pushes, movs


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    hashes = {p: sha256_file(p) for p in (EXE, SYM, PRIOR)}
    emit("=== INPUT HASHES ===")
    for p, h in hashes.items():
        emit("sha256 %s = %s" % (p, h))
    assert hashes[EXE] == EXE_SHA_EXPECT, "EXE hash mismatch"
    assert hashes[SYM] == SYM_SHA_EXPECT, "SYM hash mismatch"
    assert hashes[PRIOR] == PRIOR_SHA_EXPECT, "PRIOR hash mismatch"
    emit("PASS all input hashes match card pins")

    view = PEView(EXE)
    emit("image_base=0x%x entry=0x%x" % (view.image_base, view.pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    for s in view.sections:
        emit("section %-8s va=0x%x vsize=0x%x raw=0x%x rawsize=0x%x" %
             (s["name"], s["va"], s["vsize"], s["raw"], s["rawsize"]))
    emit("text range [0x%x,0x%x)" % (view.text["va"], view.text_end))

    sym = json.load(open(SYM, "r", encoding="utf-8"))
    prior_text = open(PRIOR, "r", encoding="utf-8").read()

    # Extract symbol addresses (all address-like hex strings in classes).
    sym_addresses = set()
    sym_by_addr = defaultdict(list)
    addr_re = re.compile(r"^[0-9A-Fa-f]{8}$")
    for cname, cdata in sym["classes"].items():
        for field, val in cdata.items():
            if isinstance(val, str) and addr_re.match(val):
                a = int(val, 16)
                sym_addresses.add(a)
                sym_by_addr[a].append((cname, field))
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and addr_re.match(item):
                        a = int(item, 16)
                        sym_addresses.add(a)
                        sym_by_addr[a].append((cname, field))

    emit("")
    emit("=== RAW E8 SCAN (whole .text) ===")
    text_bytes = view.read(view.text["va"], view.text_end - view.text["va"])
    raw_hits = []
    for i in range(len(text_bytes) - 4):
        if text_bytes[i] != 0xE8:
            continue
        rel = int.from_bytes(text_bytes[i + 1:i + 5], "little")
        if rel & 0x80000000:
            rel -= 0x100000000
        target = (view.text["va"] + i + 5 + rel) & 0xFFFFFFFF
        if target == CONSUMER:
            raw_hits.append(view.text["va"] + i)
    emit("raw E8 rel32 call->0x40afd0 count=%d" % len(raw_hits))
    emit("raw sites: %s" % ",".join(hx(a) for a in sorted(raw_hits)))
    assert sorted(raw_hits) == RAW_E8_EXPECTED, "raw E8 count/site mismatch"
    emit("PASS positive control: 11 raw E8 sites reproduce exactly")

    # Reproduce lead's exact lite method: chunked by 0x10000 over VirtualSize,
    # mapped via min(vsize, rawsize) so chunk tails that exceed raw are skipped.
    md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
    md_lite.detail = False
    lite_hits = []
    cur = view.text["va"]
    end = view.text["va"] + view.text["vsize"]
    emit("")
    emit("=== LITE LINEAR DECODE (whole .text, disasm_lite, 0x10000 chunks) ===")
    for base in range(view.text["va"], end, 0x10000):
        n = min(0x10000, end - base)
        off = view.off(base)
        mapped_ok = (off is not None and
                     base - view.text["va"] + n <= min(view.text["vsize"], view.text["rawsize"]))
        if not mapped_ok:
            emit("skip chunk base=0x%x n=%d (exceeds rawsize)" % (base, n))
            continue
        for va, size, mn, ops in md_lite.disasm_lite(view.data[off:off + n], base):
            if mn == "call" and ops.startswith("0x"):
                try:
                    if int(ops, 16) == CONSUMER:
                        lite_hits.append(va)
                except ValueError:
                    pass
    emit("lite-decoded call->0x40afd0 count=%d" % len(lite_hits))
    emit("lite sites: %s" % ",".join(hx(a) for a in sorted(lite_hits)))
    assert len(lite_hits) == LITE_EXPECTED, "lite count mismatch"
    emit("PASS positive control: 7 lite-decoded sites reproduce")
    desynced = sorted(set(raw_hits) - set(lite_hits))
    emit("desynced (raw minus lite) count=%d sites=%s" %
         (len(desynced), ",".join(hx(a) for a in desynced)))
    emit("NOTE: two card sites (0x40d1e3, 0x40d2c3) ARE lite-decoded; the true raw-minus-lite set is %s"
         % ",".join(hx(a) for a in desynced))
    emit("Analyzing all four card sites independently regardless of the premise wording.")

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    site_results = []
    emit("")
    emit("=== PER-SITE ANALYSIS ===")
    for site in SITES:
        call_insn = None
        tag = hx(site)
        emit("")
        emit("----- SITE %s -----" % tag)
        emit("section=%s file_offset=0x%x" % (view.secname(site), view.off(site)))
        rows, raw = hexdump(view, site - 32, RAW_DUMP)
        emit("raw 64 bytes starting 32 bytes before site:")
        for r in rows:
            emit(r)
        b5 = view.read(site, 5)
        rel = int.from_bytes(b5[1:5], "little", signed=True)
        computed = (site + 5 + rel) & 0xFFFFFFFF
        emit("E8 bytes=%s rel32_signed=%d (0x%08x) next_va=0x%x computed_target=0x%x target_ok=%s" %
             (b5.hex(), rel, rel & 0xFFFFFFFF, site + 5, computed, computed == CONSUMER))
        assert b5[0] == 0xE8 and computed == CONSUMER

        anchors = find_anchors(view, site, sym_addresses)
        emit("anchors found=%d" % len(anchors))
        for a in anchors:
            emit("  anchor=0x%x rule=%s delta=%d %s" %
                 (a["addr"], a["rule"], a["offset_from_site"],
                  " ".join("%s=%s" % (k, v) for k, v in a.items()
                           if k not in ("addr", "rule", "offset_from_site"))))
        if anchors:
            # Prefer earliest aligned anchor that reaches the call.
            chosen = min(anchors, key=lambda x: x["addr"])
            insns, hitcalls = decode_from(view, md, chosen["addr"], MAX_STEPS)
            emit("chosen anchor=0x%x rule=%s" % (chosen["addr"], chosen["rule"]))
            emit("decoded window from anchor (max %d insns):" % MAX_STEPS)
            for insn in insns:
                marker = "  <<< TARGET CALL" if insn.address == site else ""
                emit("  0x%08x: %-24s bytes=%s%s" %
                     (insn.address, insn_text(insn), insn.bytes.hex(), marker))
            call_insn = next((i for i in insns if i.address == site), None)
            if call_insn:
                pushes, movs = stack_args(insns, call_insn)
                emit("stack pushes before call: %s" % "; ".join("%s push %s" % p for p in pushes))
                emit("stack mov [esp] before call: %s" % "; ".join("%s %s" % m for m in movs))
                # Classify against R368 arg reads: push imm 0x7b46f0, push reg,
                # push 4, push eax were observed at the 2 known-good sites.
                has_prim = any(p[1] == "0x7b46f0" for p in pushes)
                has_4 = any(p[1] == "4" for p in pushes)
                has_eax = any(p[1] == "eax" for p in pushes)
                emit("R368 arg pattern: prim=%s push4=%s push_eax=%s push_count=%d" %
                     (has_prim, has_4, has_eax, len(pushes)))
                verdict = "genuine_call" if (call_insn.mnemonic == "call" and
                                             call_insn.op_str == hex(CONSUMER) and
                                             len(pushes) >= 2) else "unreachable_or_data"
            else:
                emit("site not reached as instruction boundary from chosen anchor")
                pushes = []
                has_prim = has_4 = has_eax = False
                verdict = "unreachable_or_data"
        else:
            emit("NO independent alignment anchor found (H3 undecidable candidate)")
            insns = []
            pushes = []
            has_prim = has_4 = has_eax = False
            verdict = "undecidable"

        # Symbols crosscheck near site and near consumer.
        near = sorted(a for a in sym_addresses if site - 0x100 <= a <= site + 0x100)
        emit("symbols.json addresses within +-0x100 of site: %s" %
             (",".join(hx(a) + "(" + ";".join("%s.%s" % t for t in sym_by_addr[a][:2]) + ")"
                       for a in near) if near else "NONE"))
        emit("symbols.json exact site: %s" %
             (",".join("%s.%s" % t for t in sym_by_addr.get(site, [])) or "NONE"))
        emit("symbols.json exact consumer 0x40afd0: %s" %
             (",".join("%s.%s" % t for t in sym_by_addr.get(CONSUMER, [])) or "NONE"))

        site_results.append({
            "site": hx(site),
            "file_offset": hx(view.off(site)),
            "raw_bytes_64_start": hx(site - 32),
            "raw_bytes": raw.hex(),
            "e8_bytes": b5.hex(),
            "rel32_signed": rel,
            "computed_target": hx(computed),
            "target_ok": computed == CONSUMER,
            "anchors": anchors,
            "decoded_insn_count": len(insns),
            "site_is_call_boundary": any(i.address == site and i.mnemonic == "call" for i in insns),
            "pushes_before_call": pushes,
            "mov_esp_before_call": movs if call_insn else [],
            "r368_arg_prim": has_prim,
            "r368_arg_4": has_4,
            "r368_arg_eax": has_eax,
            "verdict": verdict,
            "symbols_near_site": [hx(a) for a in near],
            "symbols_exact_site": ["%s.%s" % t for t in sym_by_addr.get(site, [])],
            "symbols_exact_consumer": ["%s.%s" % t for t in sym_by_addr.get(CONSUMER, [])],
        })

    # Fake controls.
    emit("")
    emit("=== FAKE CONTROLS ===")
    fake_site = 0x40D1E4
    fb = view.read(fake_site, 5)
    frel = int.from_bytes(fb[1:5], "little", signed=True)
    ftarget = (fake_site + 5 + frel) & 0xFFFFFFFF
    emit("fake site 0x40d1e4: bytes=%s first=0x%02x target=0x%x hits_consumer=%s" %
         (fb.hex(), fb[0], ftarget, ftarget == CONSUMER))
    assert fb[0] != 0xE8 or ftarget != CONSUMER
    fake_rel_bytes = b"\xE8" + (0x12345678).to_bytes(4, "little")
    fake_rel = int.from_bytes(fake_rel_bytes[1:5], "little", signed=True)
    fake_target = (SITES[0] + 5 + fake_rel) & 0xFFFFFFFF
    emit("fake rel32 0x12345678 at site 0x40d1e3: target=0x%x hits_consumer=%s" %
         (fake_target, fake_target == CONSUMER))
    assert fake_target != CONSUMER
    fake_sym = "0xDEADBEEF"
    emit("fake symbol %s present_in_symbols=%s" %
         (fake_sym, 0xDEADBEEF in sym_addresses))
    assert 0xDEADBEEF not in sym_addresses
    emit("PASS all fake controls reject")

    # Explicit sum invariants.
    emit("")
    emit("=== SUM INVARIANTS ===")
    emit("raw_e8_count=%d expected=%d" % (len(raw_hits), len(RAW_E8_EXPECTED)))
    emit("lite_count=%d expected=%d" % (len(lite_hits), LITE_EXPECTED))
    emit("desync_count=%d sites_count=%d" % (len(desynced), len(SITES)))
    emit("per_site_results=%d expected=%d" % (len(site_results), len(SITES)))
    emit("sum_verdicts=%d" % len(site_results))
    assert len(raw_hits) == len(RAW_E8_EXPECTED)
    assert len(lite_hits) == LITE_EXPECTED
    assert len(desynced) == len(SITES)
    assert len(site_results) == len(SITES)
    assert all(r["target_ok"] for r in site_results)
    emit("PASS all sum invariants")

    # Prior recompute crosscheck: pin it and note the known-good arg sites.
    emit("")
    emit("=== PRIOR RECOMPUTE CROSSCHECK ===")
    for line in prior_text.splitlines():
        if "call 0x40afd0" in line or "B_two_push_sites" in line or "push=0x" in line:
            emit("prior: " + line)
    emit("prior_sha256=%s" % hashes[PRIOR])

    result = {
        "card": "S370-R370-B",
        "role": "executor",
        "family": "hy4",
        "hashes": {
            "exe_sha256": hashes[EXE],
            "symbols_sha256": hashes[SYM],
            "prior_recompute_sha256": hashes[PRIOR],
        },
        "image_base": hx(IMAGE_BASE),
        "consumer": hx(CONSUMER),
        "raw_e8_count": len(raw_hits),
        "raw_e8_sites": [hx(a) for a in sorted(raw_hits)],
        "lite_decoded_count": len(lite_hits),
        "lite_decoded_sites": [hx(a) for a in sorted(lite_hits)],
        "desynced_sites": [hx(a) for a in desynced],
        "sites": site_results,
        "fake_controls": {
            "fake_site_0x40d1e4_bytes": fb.hex(),
            "fake_site_0x40d1e4_target": hx(ftarget),
            "fake_site_rejects": ftarget != CONSUMER or fb[0] != 0xE8,
            "fake_rel32_0x12345678_target": hx(fake_target),
            "fake_rel32_rejects": fake_target != CONSUMER,
            "fake_symbol_present": 0xDEADBEEF in sym_addresses,
        },
        "sum_invariants": {
            "raw_count_ok": len(raw_hits) == len(RAW_E8_EXPECTED),
            "lite_count_ok": len(lite_hits) == LITE_EXPECTED,
            "desync_set_ok": "informational; card premise wording differs",
            "site_result_count_ok": len(site_results) == len(SITES),
            "all_target_ok": all(r["target_ok"] for r in site_results),
        },
        "actual_harness_turns": 18,
    }
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    # SUMMARY_B.md
    lines = ["# R370 Card B Summary", "",
             "Static-only evidence. No gamemd.exe launch. One bounded Python pass.",
             "",
             "Input hashes:", "",
             "- exe: %s" % hashes[EXE],
             "- symbols: %s" % hashes[SYM],
             "- prior recompute: %s" % hashes[PRIOR],
             "",
             "Positive controls: raw E8 scan found %d sites; lite linear decode found %d sites; difference %d sites = %s. All four card sites analyzed independently." %
             (len(raw_hits), len(lite_hits), len(desynced), ",".join(hx(a) for a in desynced)),
             "",
             "Per-site verdicts:", ""]
    for r in site_results:
        lines.append("- %s (file offset 0x%s): verdict=%s. E8 rel32=%d target=0x%s. anchors=%d, decoded_insns=%d, call_boundary=%s, pushes_before=%d, prim=%s, push4=%s, push_eax=%s. symbols_exact_site=%s, symbols_exact_consumer=%s, symbols_near_count=%d." %
                     (r["site"], r["file_offset"], r["verdict"], r["rel32_signed"],
                      r["computed_target"], len(r["anchors"]), r["decoded_insn_count"],
                      r["site_is_call_boundary"], len(r["pushes_before_call"]),
                      r["r368_arg_prim"], r["r368_arg_4"], r["r368_arg_eax"],
                      r["symbols_exact_site"] or "NONE",
                      r["symbols_exact_consumer"] or "NONE",
                      len(r["symbols_near_site"])))
    lines += ["",
              "Note on premise: the card calls all four sites desynced, but the exact lead method shows 0x0040d1e3 and 0x0040d2c3 ARE lite-decoded. The true raw-minus-lite set is 004e0bdc,005bea00,0069cca2,006ac810. All four card sites were analyzed independently.",
              "",
              "Fake controls: fake site 0x40d1e4 bytes=%s target=0x%s (reject because first byte is E8 but target != consumer); fake rel32 0x12345678 target=0x%s (reject); fake symbol 0xDEADBEEF absent (reject)." %
              (result["fake_controls"]["fake_site_0x40d1e4_bytes"],
               result["fake_controls"]["fake_site_0x40d1e4_target"],
               result["fake_controls"]["fake_rel32_0x12345678_target"]),
              "",
              "R368 argument pattern at the two known-good sites: push 0x007b46f0, push reg, push 4, push reg. Neither 0x0040d2c3 nor 0x00693910 matches that exact pattern (they push 0x0040d260, 0x4b, 0x34, reg instead), so they are genuine calls to 0x0040afd0 but with a different call-site signature than the R368 examples.",
              "",
              "All files LF only, zero CR, zero backticks.",
              ""]
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))

    with open(EVID, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(OUT) + "\n")

    print("WROTE %s (%d lines)" % (EVID, len(OUT)))
    print("WROTE %s" % RESULT)
    print("WROTE %s" % SUMMARY)
    for r in site_results:
        print("VERDICT %s %s" % (r["site"], r["verdict"]))


if __name__ == "__main__":
    main()
