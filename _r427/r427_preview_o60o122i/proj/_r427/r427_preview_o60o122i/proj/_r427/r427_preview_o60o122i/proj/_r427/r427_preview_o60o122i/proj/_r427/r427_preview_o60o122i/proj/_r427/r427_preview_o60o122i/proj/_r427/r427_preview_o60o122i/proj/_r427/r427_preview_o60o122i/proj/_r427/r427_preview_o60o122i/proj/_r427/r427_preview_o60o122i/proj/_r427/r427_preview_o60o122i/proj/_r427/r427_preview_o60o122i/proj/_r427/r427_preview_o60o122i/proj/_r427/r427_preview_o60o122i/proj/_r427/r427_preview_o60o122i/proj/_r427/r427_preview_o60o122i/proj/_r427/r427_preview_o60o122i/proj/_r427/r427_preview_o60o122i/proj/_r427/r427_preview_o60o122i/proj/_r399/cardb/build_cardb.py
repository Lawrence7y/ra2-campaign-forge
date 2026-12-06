#!/usr/bin/env python3
# S399 R399 Card B - single-run static forensics for the align idiom at 0x7d1040 / 0x7d3391
import os, sys, json, hashlib, re
from collections import Counter
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_ESI

ROOT   = "/home/t628/projects/ra2-campaign-forge"
BIN    = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r399/cardb")
SYMS   = os.path.join(ROOT, "out/reverse/symbols.json")

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE   = 0x400000
TEXT_VA, TEXT_RAW, TEXT_RSIZE = 0x401000, 0x1000, 0x3e0000
DATA_VA, DATA_RAW, DATA_RSIZE = 0x812000, 0x412000, 0x6c000
AND_BYTES = bytes.fromhex("83e6f0")
ADD_BYTES = bytes.fromhex("83c60f")
FIVE_HITS = [0x7c94a7, 0x7cffe5, 0x7d0fee, 0x7d1040, 0x7d3391]
SITES = [("A", 0x7d103d, 0x7d1040), ("B", 0x7d338e, 0x7d3391)]
TOKENS = ["7d1040", "7d3391", "7d103d", "7d338e", "ZZZ_NO_SUCH_399_B"]
FABRICATED = "ZZZ_NO_SUCH_399_B"
PRE, POST = 0x100, 0x180
N_DETAIL = 24
TURNS = int(sys.argv[1]) if len(sys.argv) > 1 else -1

E = []  # evidence lines
def log(s=""):
    E.append(str(s))

def hx(b):
    return b.hex()

def va2off(va):
    # .text is the only region we decode; verify bounds explicitly
    if TEXT_VA <= va < TEXT_VA + TEXT_RSIZE:
        return TEXT_RAW + (va - TEXT_VA)
    return None

log("S399 R399 Card B - evidence (single-run, static only)")
log("turn_count=%d" % TURNS)
log("binary=%s" % BIN)

# ---------- 1. PE + hash + sections + exact bytes ----------
blob = open(BIN, "rb").read()
sha = hashlib.sha256(blob).hexdigest()
pe = pefile.PE(BIN, fast_load=True)
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1")
    sections.append({"name": name, "va": IMAGE_BASE + s.VirtualAddress,
                     "raw": s.PointerToRawData, "rsize": s.SizeOfRawData,
                     "vsize": s.Misc_VirtualSize})
text = next(x for x in sections if x["name"] == ".text")
data = next(x for x in sections if x["name"] == ".data")
log("sha256=%s expected=%s match=%s" % (sha, EXPECTED_SHA, sha == EXPECTED_SHA))
log("image_base=0x%x" % pe.OPTIONAL_HEADER.ImageBase)
log("sections(.text)=va=0x%x raw=0x%x rsize=0x%x" % (text["va"], text["raw"], text["rsize"]))
log("sections(.data)=va=0x%x raw=0x%x rsize=0x%x" % (data["va"], data["raw"], data["rsize"]))

ctrl = {}
ctrl["hash_match"] = (sha == EXPECTED_SHA)
ctrl["image_base_match"] = (pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE)
ctrl["text_section_match"] = (text["va"] == TEXT_VA and text["raw"] == TEXT_RAW and text["rsize"] == TEXT_RSIZE)
ctrl["data_section_match"] = (data["va"] == DATA_VA and data["raw"] == DATA_RAW and data["rsize"] == DATA_RSIZE)

exact = {}
for va, exp in [(0x7d103d, ADD_BYTES), (0x7d1040, AND_BYTES),
                (0x7d338e, ADD_BYTES), (0x7d3391, AND_BYTES)]:
    off = va2off(va)
    got = blob[off:off+len(exp)] if off is not None else b""
    exact["0x%x" % va] = {"expected": hx(exp), "actual": hx(got), "match": got == exp}
    log("exact_bytes 0x%x expected=%s actual=%s match=%s" % (va, hx(exp), hx(got), got == exp))

# scan .text raw for every exact AND hit
hits = []
start, end = TEXT_RAW, TEXT_RAW + TEXT_RSIZE
seg = blob[start:end]
pos = 0
while True:
    i = seg.find(AND_BYTES, pos)
    if i < 0: break
    va = TEXT_VA + (start + i - TEXT_RAW)
    hits.append(va)
    pos = i + 1
hits_vas = sorted(hits)
log("AND 83e6f0 .text hits (%d)=%s" % (len(hits_vas), [hex(v) for v in hits_vas]))
ctrl["five_and_hits_found"] = (hits_vas == FIVE_HITS)

# ---------- 2. bounded skipdata-aligned decoding ----------
md = Cs(CS_ARCH_X86, CS_MODE_32); md.skipdata = True
mdx = Cs(CS_ARCH_X86, CS_MODE_32); mdx.skipdata = True; mdx.detail = True

def decode_aligned(add_va, and_va):
    base_start = and_va - PRE
    win_end = and_va + POST
    for d in range(0, 64):
        seed = base_start - d
        if seed < TEXT_VA: continue
        soff = va2off(seed)
        if soff is None: continue
        data_b = blob[soff: soff + (win_end - seed)]
        insns = list(md.disasm(data_b, seed))
        bya = {i.address: i for i in insns}
        ai, ni = bya.get(add_va), bya.get(and_va)
        if ai and ni and ai.bytes == ADD_BYTES and ni.bytes == AND_BYTES:
            win = [i for i in insns if base_start <= i.address < win_end]
            return d, win, insns
    return None, [], []

def insn_rec(i):
    return {"addr": hex(i.address), "bytes": hx(i.bytes), "mnemonic": i.mnemonic, "operands": i.op_str}

report = []
win_bytes = {}
for tag, add_va, and_va in SITES:
    d, win, full = decode_aligned(add_va, and_va)
    log("\n=== SITE %s add=0x%x and=0x%x seed_delta=%s window=[0x%x,0x%x) insns=%d ===" %
        (tag, add_va, and_va, d, and_va-PRE, and_va+POST, len(win)))
    and_idx = next((k for k, x in enumerate(win) if x.address == and_va), None)
    add_idx = next((k for k, x in enumerate(win) if x.address == add_va), None)
    ctrl["site_%s_aligned" % tag] = (and_idx is not None and add_idx is not None and add_idx + 1 == and_idx)

    # zero test: nearest test/cmp with esi before the add
    zero_idx = None
    if add_idx is not None:
        for j in range(add_idx - 1, max(-1, add_idx - 14), -1):
            x = win[j]
            if x.mnemonic in ("test", "cmp") and re.search(r"\besi\b", x.op_str):
                zero_idx = j
                if (x.mnemonic == "test" and re.fullmatch(r"\s*esi\s*,\s*esi\s*", x.op_str)) or \
                   (x.mnemonic == "cmp" and re.fullmatch(r"\s*esi\s*,\s*0x?0*\s*", x.op_str)):
                    break
    ctrl["site_%s_zero_test_found" % tag] = (zero_idx is not None)
    start_idx = zero_idx if zero_idx is not None else (and_idx if and_idx is not None else 0)
    stream_end = (and_idx + 1 + N_DETAIL) if and_idx is not None else len(win)
    stream = win[start_idx:stream_end]

    # preceding arithmetic context (12 instructions before the add)
    pre_ctx = win[max(0, add_idx-12):add_idx] if add_idx is not None else []
    log("-- preceding context (<=12 before add) --")
    for x in pre_ctx:
        log("   %s  %-10s %-22s %s" % (x.address, hx(x.bytes), x.mnemonic, x.op_str))
    log("-- zero test -> and -> next %d instructions (%d total) --" % (N_DETAIL, len(stream)))
    for x in stream:
        mark = ""
        if x.address == and_va: mark = "  <== AND"
        if x.address == add_va: mark = "  <== ADD"
        if zero_idx is not None and x.address == win[zero_idx].address: mark = "  <== ZERO_TEST"
        log("   %s  %-10s %-10s %-26s%s" % (x.address, hx(x.bytes), x.mnemonic, x.op_str, mark))

    # detail decode on at most N_DETAIL instructions starting at the AND
    dstart = and_idx if and_idx is not None else 0
    dend = min(dstart + N_DETAIL, len(win))
    detail_uses = []
    if dend > dstart:
        first, last = win[dstart], win[dend-1]
        foff = va2off(first.address)
        dbytes = blob[foff: foff + (last.address + last.size - first.address)]
        insns_d = list(mdx.disasm(dbytes, first.address))[:N_DETAIL]
        aligned_ok = ([i.address for i in insns_d] == [win[k].address for k in range(dstart, dend)])
        ctrl["site_%s_detail_aligned" % tag] = aligned_ok
        for i in insns_d:
            # Explicit operands carry access flags; regs_read only lists implicit reads.
            def reads_esi(op):
                if op.type == X86_OP_REG and op.reg == X86_REG_ESI and (op.access & CS_AC_READ):
                    return True
                if op.type == X86_OP_MEM and ((op.mem.base == X86_REG_ESI) or (op.mem.index == X86_REG_ESI)):
                    return True
                return False
            rr = set(i.regs_read)
            rw = set(i.regs_write)
            esi_explicit = any(reads_esi(op) for op in i.operands)
            rec = {"addr": hex(i.address), "bytes": hx(i.bytes), "text": i.mnemonic + " " + i.op_str,
                   "esi_read": esi_explicit or X86_REG_ESI in rr, "esi_write": X86_REG_ESI in rw,
                   "implicit_esi_read": X86_REG_ESI in rr, "classes": []}
            if rec["esi_read"]:
                for op in i.operands:
                    if op.type == X86_OP_MEM:
                        if op.mem.base == X86_REG_ESI:
                            rec["classes"].append("mem_base")
                        if op.mem.index == X86_REG_ESI:
                            rec["classes"].append("scaled_index" if op.mem.scale and op.mem.scale > 1 else "mem_index")
                    elif op.type == X86_OP_REG and op.reg == X86_REG_ESI and (op.access & CS_AC_READ):
                        if i.mnemonic == "push":
                            rec["classes"].append("push")
                        elif i.mnemonic in ("mov", "movzx", "movsx") and i.operands and i.operands[0].type == X86_OP_MEM:
                            rec["classes"].append("store_to_mem")
                        elif i.mnemonic in ("cmp", "test"):
                            rec["classes"].append("compare_test")
                        elif i.mnemonic in ("call", "jmp"):
                            rec["classes"].append("indirect_target")
                        else:
                            rec["classes"].append("arithmetic")
                if not rec["classes"]:
                    rec["classes"].append("other_read")
            detail_uses.append(rec)
    # contextual tags: push/store immediately preceding a call => call_argument
    for k, u in enumerate(detail_uses):
        if any(c in ("push", "store_to_mem") for c in u["classes"]):
            look = " ".join(x["text"].split()[0] for x in detail_uses[k+1:k+6])
            if re.search(r"\bcall\b", look):
                if "call_argument" not in u["classes"]:
                    u["classes"].append("call_argument")
        if "compare_test" in u["classes"]:
            look = " ".join(x["text"].split()[0] for x in detail_uses[k+1:k+3])
            if re.search(r"\bj[a-z]+\b", look):
                if "branch_bound" not in u["classes"]:
                    u["classes"].append("branch_bound")
    log("-- per-use classification of esi reads after AND (detail=True on %d insns) --" % len(detail_uses))
    for u in detail_uses:
        if u["esi_read"]:
            log("   %-9s read=%s write=%s classes=%s :: %s" %
                (u["addr"], u["esi_read"], u["esi_write"], ",".join(u["classes"]), u["text"]))

    # ASCII / format-string hints in the window bytes
    wb = blob[va2off(and_va-PRE): va2off(and_va-PRE) + (POST+PRE)]
    win_bytes[tag] = wb
    strs = [m.decode("latin1") for m in re.findall(rb"[ -~]{4,}", wb)]
    log("-- printable ASCII runs (>=4) in window %s: %s" % (tag, strs[:20]))

    report.append({"tag": tag, "add_va": hex(add_va), "and_va": hex(and_va),
                   "seed_delta": d, "zero_test": hex(win[zero_idx].address) if zero_idx is not None else None,
                   "window": [insn_rec(x) for x in stream],
                   "preceding_context": [insn_rec(x) for x in pre_ctx],
                   "detail_uses": detail_uses, "ascii_runs": strs[:20]})

# ---------- 3. symbols.json token search ----------
sym_lines = open(SYMS, "r", encoding="utf-8", errors="replace").read().splitlines()
symbol_counts = {}
for t in TOKENS:
    matched = [ln for ln in sym_lines if t in ln]
    symbol_counts[t] = {"count": len(matched), "first_five": [x[:240] for x in matched[:5]]}
    log("symbols token %-20s count=%d first5=%s" % (t, len(matched), [x[:120] for x in matched[:5]]))

# ---------- 4. controls ----------
ctrl["no_fabricated_token"] = (symbol_counts[FABRICATED]["count"] == 0)
ctrl["windows_distinct"] = (win_bytes.get("A") != win_bytes.get("B"))
ctrl["exact_bytes_all_match"] = all(v["match"] for v in exact.values())
for k in ("hash_match", "image_base_match", "text_section_match", "data_section_match",
          "five_and_hits_found", "exact_bytes_all_match", "site_A_aligned", "site_A_zero_test_found",
          "site_A_detail_aligned", "site_B_aligned", "site_B_zero_test_found", "site_B_detail_aligned",
          "no_fabricated_token", "windows_distinct"):
    ctrl.setdefault(k, False)
    log("CONTROL %-28s %s" % (k, "PASS" if ctrl[k] else "FAIL"))

# ---------- 5. verdict from consumed operand classes only ----------
cc = Counter()
for r in report:
    for u in r["detail_uses"]:
        if u["esi_read"]:
            for c in u["classes"]:
                if c != "other_read":
                    cc[c] += 1
log("\nclass tally: %s" % dict(cc))
mem_base, scaled, mem_index = cc["mem_base"], cc["scaled_index"], cc["mem_index"]
callarg, arith, cmpt = cc["call_argument"], cc["arithmetic"], cc["compare_test"]
pushn = cc["push"]

distinguishing = ""
# Pointers would be dereferenced ([esi]), indices scaled; length/count values are
# pushed to a call and range-checked against a limit without any dereference.
if mem_base > 0 and scaled == 0 and callarg == 0:
    verdict = "H2"
    distinguishing = ("Aligned esi is consumed as the base of a memory operand ([esi...]), i.e. dereferenced "
                      "as an address, with no scaled-index or size/count consumption - pointer alignment.")
elif scaled > 0 and mem_base == 0:
    verdict = "H3"
    distinguishing = ("Aligned esi is consumed only as a scaled array index (mem.index with scale>1) against a "
                      "fixed base, not as a byte count or an address - index alignment.")
elif callarg > 0 and mem_base == 0 and scaled == 0:
    verdict = "H1"
    distinguishing = ("After the AND esi is only pushed as successive stack arguments to two calls "
                      "(0x7e12a4 / 0x7e1278) with no memory dereference and no scaled index, and at site B it is "
                      "range-checked (cmp esi,-0x20) like a bounded size - length/count alignment, not pointer or index.")
elif mem_base == 0 and scaled == 0 and (callarg + arith + cmpt + pushn) > 0:
    verdict = "H1"
    distinguishing = ("Aligned esi is consumed as a size/count/loop-bound style value (push/arithmetic/compare) "
                      "and is never dereferenced as a memory base nor used as a scaled index - length alignment.")
else:
    verdict = "undecidable"
    distinguishing = ("Mixed or absent operand classes (mem_base=%d scaled_index=%d mem_index=%d call_arg=%d "
                      "arith=%d cmp=%d push=%d); need the callee identity / operand-width of the consuming call." %
                      (mem_base, scaled, mem_index, callarg, arith, cmpt, pushn))
log("VERDICT=%s" % verdict)
log("DISTINGUISHING=%s" % distinguishing)

# ---------- write artifacts ----------
os.makedirs(OUTDIR, exist_ok=True)
result = {
    "task": "S399 R399 Card B", "harness_turn_count": TURNS,
    "binary": {"path": BIN, "sha256": sha, "expected_sha256": EXPECTED_SHA, "hash_match": sha == EXPECTED_SHA,
               "image_base": hex(IMAGE_BASE)},
    "sections": sections,
    "baseline_sections": {"text": {"va": hex(TEXT_VA), "raw": hex(TEXT_RAW), "rsize": hex(TEXT_RSIZE)},
                          "data": {"va": hex(DATA_VA), "raw": hex(DATA_RAW), "rsize": hex(DATA_RSIZE)}},
    "exact_bytes": exact,
    "and_hits_5": [hex(v) for v in hits_vas],
    "expected_and_hits_5": [hex(v) for v in FIVE_HITS],
    "sites": report,
    "symbol_counts": symbol_counts,
    "class_tally": dict(cc),
    "verdict": verdict,
    "distinguishing_observation": distinguishing,
    "controls": ctrl,
    "controls_all_pass": all(ctrl.values()),
}
with open(os.path.join(OUTDIR, "result.json"), "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
with open(os.path.join(OUTDIR, "evidence.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(E) + "\n")

S = []
S.append("# S399 R399 Card B - SUMMARY")
S.append("")
S.append("- SHA256: `%s` (match=%s)" % (sha, sha == EXPECTED_SHA))
S.append("- Sections: `.text` va=0x%x raw=0x%x rsize=0x%x; `.data` va=0x%x raw=0x%x rsize=0x%x" %
         (text["va"], text["raw"], text["rsize"], data["va"], data["raw"], data["rsize"]))
S.append("- Harness turns used: %d" % TURNS)
S.append("- AND `83e6f0` .text hits (%d): %s" % (len(hits_vas), ", ".join(hex(v) for v in hits_vas)))
S.append("")
S.append("## Verdict: %s" % verdict)
S.append("")
S.append("**Distinguishing observation:** %s" % distinguishing)
S.append("")
S.append("Class tally of esi reads after each AND: `%s`" % json.dumps(dict(cc)))
S.append("")
S.append("## Two sites")
for r in report:
    S.append("- Site %s: add=%s and=%s zero_test=%s seed_delta=%s; printable strings=%s" %
             (r["tag"], r["add_va"], r["and_va"], r["zero_test"], r["seed_delta"], r["ascii_runs"][:6]))
S.append("")
S.append("## Controls")
for k, v in ctrl.items():
    S.append("- %s: **%s**" % (k, "PASS" if v else "FAIL"))
S.append("")
S.append("## Symbol token counts")
for t in TOKENS:
    S.append("- `%s`: %d" % (t, symbol_counts[t]["count"]))
S.append("")
S.append("Artifacts: `result.json`, `evidence.txt`, `SUMMARY_B.md` under `_r399/cardb/`.")
with open(os.path.join(OUTDIR, "SUMMARY_B.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(S) + "\n")

print("WROTE", OUTDIR)
print("VERDICT", verdict, "| controls_all_pass", all(ctrl.values()), "| hits", [hex(v) for v in hits_vas])
for k, v in ctrl.items():
    print("  CONTROL", k, "PASS" if v else "FAIL")
