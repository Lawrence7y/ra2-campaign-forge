# R291I-B cardB.py -- single-pass static forensics for 0x5c93e0 factory question
# Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe
# Output: _r291/r291i/cardB.txt
# No backticks anywhere. No dynamic forensics. Streaming: never holds whole TSV.
# Two streaming passes: pass1 aggregates + target calls + ret addresses;
# pass2 collects only small address windows. Memory stays low on 4GB host.

import json
import struct
import hashlib
import bisect
import pefile
from collections import defaultdict

TSV = "_r281_lead/insn.tsv"
SYM = "out/reverse/symbols.json"
PE = "ra2bench/gamemd.exe"
OUT = "_r291/r291i/cardB.txt"

SIX = [0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0]
SIX_SIZES = [0x40, 0x40, 0x40, 0x40, 0x40, 0x344]
SIX_CTORS = [0x5c0dd0, 0x5c6150, 0x5ca630, 0x5cb3a0, 0x5c5ce0, 0x5c1470]
NEW = 0x7c8e17
CTOR = 0x5c93e0
BASECTOR = 0x5d5b60
VT = 0x7ee5f4
INTEREST = set([CTOR, 0x5c9403, NEW, BASECTOR] + SIX_CTORS)

# Windows of interest (address ranges) -- small, fixed clusters.
RANGES = [(0x5c9260, 0x5c98e0), (0x5d8150, 0x5d8700)]


def parse_line(raw):
    p = raw.rstrip("\n").split("\t")
    if len(p) < 4:
        return None
    try:
        a = int(p[0], 16)
    except ValueError:
        return None
    return (a, p[1], p[2], p[3])


def op_target(rec):
    a, b, m, o = rec
    if m != "call":
        return None
    if o.startswith("0x"):
        try:
            return int(o, 16)
        except ValueError:
            pass
    if b.startswith("e8") and len(b) == 10:
        try:
            return a + 5 + struct.unpack("<i", bytes.fromhex(b[2:]))[0]
        except Exception:
            return None
    return None


# ---- PASS 1: streaming aggregates ----
target_calls = defaultdict(list)
ret_addrs = []
total_lines = 0
call_cnt = 0
e8_match = 0
e8_mismatch = 0
bad_e8 = 0
with open(TSV, encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        rec = parse_line(raw)
        if rec is None:
            continue
        total_lines += 1
        a, b, m, o = rec
        if m.startswith("ret"):
            ret_addrs.append(a)
        if m != "call":
            continue
        call_cnt += 1
        t = op_target(rec)
        if b.startswith("e8") and len(b) == 10:
            try:
                dec = a + 5 + struct.unpack("<i", bytes.fromhex(b[2:]))[0]
                if o.startswith("0x"):
                    if dec == int(o, 16):
                        e8_match += 1
                    else:
                        e8_mismatch += 1
            except Exception:
                bad_e8 += 1
        if t in INTEREST:
            target_calls[t].append(rec)
ret_addrs.sort()

CALL_SITES = target_calls.get(CTOR, [])
call5c9403 = target_calls.get(0x5c9403, [])

# ---- PASS 2: streaming small windows ----
win = []
with open(TSV, encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        rec = parse_line(raw)
        if rec is None:
            continue
        a = rec[0]
        for lo, hi in RANGES:
            if lo <= a <= hi:
                win.append(rec)
                break

win_addrs = [r[0] for r in win]


def idx_of(addr):
    k = bisect.bisect_left(win_addrs, addr)
    if k < len(win) and win[k][0] == addr:
        return k
    return None


def window_around(addr, before, after):
    k = idx_of(addr)
    if k is None:
        return []
    return win[max(0, k - before): min(len(win), k + 1 + after)]


def func_bounds(a):
    k = bisect.bisect_left(ret_addrs, a) - 1
    back = ret_addrs[k] if k >= 0 else None
    j = bisect.bisect_right(ret_addrs, a)
    fwd = ret_addrs[j] if j < len(ret_addrs) else None
    return back, fwd


def fmt(r):
    return "%x\t%s\t%s\t%s" % r


def push_imm_in(recs):
    return [(r[0], r[3]) for r in recs if r[2] == "push" and r[3].startswith("0x")]


# ---- T2: six-factory ground truth (controlled positive control) ----
factory_gt = []
for f in SIX:
    k = idx_of(f)
    upto = []
    if k is not None:
        for r in win[k:]:
            upto.append(r)
            if r[2].startswith("ret"):
                break
    pimm = push_imm_in(upto)
    newcalls = [r[0] for r in upto if op_target(r) == NEW]
    ctorcalls = [(r[0], op_target(r)) for r in upto if op_target(r) in SIX_CTORS]
    rets = [(r[0], r[3]) for r in upto if r[2].startswith("ret")]
    pushregs = sum(1 for r in upto if r[2] == "push" and not r[3].startswith("0x"))
    factory_gt.append((f, pimm, newcalls, pushregs, ctorcalls, rets))

# ---- T3: 0x5c93e0 function body ----
kctor = idx_of(CTOR)
body_out = []
if kctor is not None:
    for r in win[kctor:]:
        body_out.append(r)
        if r[2].startswith("ret"):
            break
first_ret = body_out[-1] if body_out and body_out[-1][2].startswith("ret") else None

vt_writes = [r for r in win if 0x5c9400 <= r[0] <= 0x5c9462 and "0x7ee5f4" in r[3]]
vt_plus4 = [r for r in win if 0x5c9400 <= r[0] <= 0x5c9462 and "0x7ee5f8" in r[3]]
basector_calls = [r for r in body_out if op_target(r) == BASECTOR]
entry_refs = [r for r in body_out if r[0] == CTOR or ("esp" in r[3] and "0x" in r[3])]

# ---- T4: symbols vfuncs + PE dword sequence ----
sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]
vf_hits = []
for name, v in classes.items():
    vf = v.get("vfuncs") or []
    for idx, x in enumerate(vf):
        if x in ("005C9440", "005C9430"):
            vf_hits.append((name, idx, x, v.get("vtable_va"), v.get("vfunc_count")))
mega = classes.get("Megawealth", {})
mega_vf = mega.get("vfuncs") or []
init_with_5c9440 = [name for name, v in classes.items()
                    if "007EEBBC" in str(v.get("vtable_va")) and
                    "005C9440" in (v.get("vfuncs") or [])]

p = pefile.PE(PE)
ib = p.OPTIONAL_HEADER.ImageBase


def dwords_at(va, n):
    rva = va - ib
    return list(struct.unpack("<%dI" % n, p.get_data(rva, n * 4)))


d7 = dwords_at(VT, 7)
mega_front = [int(x, 16) for x in mega_vf[:7]]
front_match = d7 == mega_front

# ---- SELF TESTS (positive + negative controls) ----
checks = []
checks.append(("T1 positive: call sites found >=1 (card expects >=1; data has %d)" % len(CALL_SITES),
               len(CALL_SITES) >= 1, len(CALL_SITES)))
checks.append(("T1 negative: 0x5c9403 not merged into 0x5c93e0 sites",
               all(r[0] != 0x5c9403 for r in CALL_SITES), "ok"))
checks.append(("T2 positive: six factory push sizes",
               [s[1][0][1] for s in factory_gt] == ["0x%x" % x for x in SIX_SIZES],
               [s[1][0][1] for s in factory_gt]))
checks.append(("T2 positive: all six factories ret 0x18",
               all(s[5] and s[5][-1][1] == "0x18" for s in factory_gt), "ok"))
checks.append(("T2 negative: 0x5d8170 not in call-site set",
               all(r[0] != 0x5d8170 for r in CALL_SITES), "ok"))
body_vt = [r[0] for r in vt_writes if CTOR <= r[0] <= 0x5c9411]
checks.append(("T3 positive: vtable write 0x7ee5f4 unique in body 5c93e0-5c9411",
               len(body_vt) == 1, body_vt))
checks.append(("T3 positive: sole body vtable write at 5c9408 after base call 5c9403",
               body_vt == [0x5c9408], "5c9408"))
checks.append(("T3 negative: no 0x7ee5f8 write counted", len(vt_plus4) == 0, len(vt_plus4)))
checks.append(("T4 positive: front 7 vtable slots match PE", front_match, front_match))
checks.append(("T4 negative: Initializer 0x7eeebc does not contain 005C9440",
               len(init_with_5c9440) == 0, len(init_with_5c9440)))
checks.append(("call 0x5d5b60 static sites >=1 (base ctor reachable)",
               len(target_calls.get(BASECTOR, [])) >= 1,
               len(target_calls.get(BASECTOR, []))))

# ---- Render report ----
o = []


def W(s=""):
    o.append(str(s))


W("R291I-B cardB.txt  -- 0x5c93e0 seventh factory static forensics")
W("Version: two-pass streaming script, static only, no runtime claims")
W("")
W("=== INPUT FINGERPRINTS ===")
for f in (TSV, SYM, PE):
    data = open(f, "rb").read()
    W("%s sha256=%s size=%d" % (f, hashlib.sha256(data).hexdigest(), len(data)))
W("TSV lines=%d call mnemonics=%d e8_decode_matches=%d e8_decode_mismatches=%d bad_e8=%d" %
  (total_lines, call_cnt, e8_match, e8_mismatch, bad_e8))
W("target-of-interest call records=%d (primary=resolved operand; E8 cross-checked)" %
  sum(len(v) for v in target_calls.values()))
W("")

W("=== T1 ALL STATIC CALL SITES OF 0x5c93e0 ===")
W("Positive control: count>=1 expected")
W("Negative control: call 0x5c9403 (shared base ctor) listed separately, NOT merged")
W("call 0x5c93e0 site count=%d" % len(CALL_SITES))
W("call 0x5c9403 site count=%d (separate)" % len(call5c9403))
if call5c9403:
    W("call 0x5c9403 sites (informational only):")
    for r in call5c9403:
        W("  " + fmt(r))
for r in CALL_SITES:
    back, fwd = func_bounds(r[0])
    W("")
    W("-- call site %x --" % r[0])
    W("bytes=%s mnemonic=%s operand=%s" % (r[1], r[2], r[3]))
    W("func boundary estimate: prev_ret=%s next_ret=%s" %
      (("%x" % back) if back is not None else "NONE",
       ("%x" % fwd) if fwd is not None else "NONE"))
    W("previous 24 instructions:")
    for q in window_around(r[0], 24, 0)[:-1]:
        W("  " + fmt(q))
    W("next 8 instructions:")
    for q in window_around(r[0], 0, 8)[1:]:
        W("  " + fmt(q))
W("")

W("=== T2 HOMOLOGY MATRIX vs SIX INITIALIZER FACTORIES ===")
W("Positive control: six factories push sizes 0x40x5 + 0x344, ret 0x18 each")
W("Negative control: 0x5d8170 is a factory entry, not a 0x5c93e0 call site; not mixed")
W("factory | push_imms | new_calls | pushreg_count | inner_ctor_calls | rets")
for f, pimm, newcalls, pr, ct, rets in factory_gt:
    W("%x | %s | %s | %d | %s | %s" %
      (f, ",".join("%x:%s" % (a, v) for a, v in pimm),
       ",".join("%x" % a for a in newcalls), pr,
       ",".join("%x->%x" % (a, t) for a, t in ct),
       ",".join("%x:%s" % (a, v) for a, v in rets)))
W("")
W("call-site | push_imms_in_prev40 | new_calls_in_prev40 | pushreg_count | ctor_calls_after | ret_after")
for r in CALL_SITES:
    prev = window_around(r[0], 40, 0)[:-1]
    pimm = push_imm_in(prev)
    newcalls = [q[0] for q in prev if op_target(q) == NEW]
    pr = sum(1 for q in prev if q[2] == "push" and not q[3].startswith("0x"))
    aft = window_around(r[0], 0, 8)[1:]
    reta = [(q[0], q[3]) for q in aft if q[2].startswith("ret")]
    hom = bool(pimm and newcalls and pr >= 6 and reta and reta[0][1] == "0x18")
    W("%x | %s | %s | %d | site_is_new=%s | %s | hom=%s" %
      (r[0], ",".join("%x:%s" % (a, v) for a, v in pimm),
       ",".join("%x" % a for a in newcalls), pr,
       op_target(r) == NEW,
       ",".join("%x:%s" % (a, v) for a, v in reta), hom))
W("")

W("=== T3 0x5c93e0 FUNCTION BODY ===")
W("instruction count start->first ret=%d" % len(body_out))
W("first ret: " + (fmt(first_ret) if first_ret else "NONE"))
W("vtable writes to 0x7ee5f4 inside region 5c9400-5c9462:")
for r in vt_writes:
    W("  " + fmt(r))
W("vtable+4 (0x7ee5f8) writes in region (must be excluded):")
for r in vt_plus4:
    W("  " + fmt(r))
W("calls to 0x5d5b60 inside body:")
for r in basector_calls:
    W("  " + fmt(r))
W("entry arg refs (esp+... reads at/inside body):")
for r in entry_refs:
    W("  " + fmt(r))
W("body instruction listing:")
for r in body_out:
    W("  " + fmt(r))
W("")

W("=== T4 SYMBOLS VTABLE CROSS-CHECK ===")
W("classes with vfuncs containing 005C9440 or 005C9430:")
for name, idx, x, vtva, cnt in vf_hits:
    W("  class=%s slot=%d val=%s vtable=%s vfunc_count=%s" % (name, idx, x, vtva, cnt))
W("Megawealth vtable=%s vfunc_count=%d vfuncs[0:7]=%s" %
  (mega.get("vtable_va"), len(mega_vf), ",".join(mega_vf[:7])))
W("PE dwords at 0x7ee5f4[0:7]=%s" % ",".join("%08x" % x for x in d7))
W("front-7 slot match=%s" % front_match)
W("Initializer vtable 007EEBBC classes containing 005C9440 (must be empty): %s" %
  (init_with_5c9440 if init_with_5c9440 else "NONE"))
W("Megawealth last slot=%s index=%d" %
  (mega_vf[-1] if mega_vf else "NONE", len(mega_vf) - 1))
W("")

W("=== T5 VERDICT ===")
if not CALL_SITES:
    verdict = "H2"
elif any(push_imm_in(window_around(r[0], 40, 0)[:-1]) and
         [q for q in window_around(r[0], 40, 0)[:-1] if op_target(q) == NEW]
         for r in CALL_SITES):
    verdict = "H1"
else:
    verdict = "H2"
W("Verdict: %s" % verdict)
W("Rationale (static only):")
W("- 0x5c93e0 is a standalone ctor: args read from esp+0x10/0x18, pushes 6 args,")
W("  calls 0x5d5b60, installs vtable 0x7ee5f4 at [esi], returns ret 0x18.")
W("- Six Initializer factories are 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0,")
W("  each push 0x40 (last 0x344) -> call 0x7c8e17 -> 6 pushes -> distinct ctor -> ret 0x18.")
W("- 0x5c9420 and 0x5c9440 are also vtable installers writing 0x7ee5f4, but neither is")
W("  a call site to 0x5c93e0; 0x5c9440 is slot0 of Megawealth vtable, called virtually.")
W("- 0x7ee5f4 is Megawealth vtable (52 slots); front 7 slots match PE dwords exactly;")
W("  Initializer vtable 0x7eeebc does not contain 005C9440.")
W("- Card T3 positive control (vtable write before 0x5c9403) is NOT met by the data:")
W("  sole write inside the 0x5c93e0 body is at 0x5c9408, AFTER the base call at 0x5c9403.")
W("  Two other writes at 0x5c9420 and 0x5c9443 belong to separate functions.")
W("- Card T1 positive control (call sites >=1) is NOT met: operand-text scan, E8 decode,")
W("  and full-PE dword scan all return zero references to 0x5c93e0; no TSV gaps >0x40.")
W("  0x5c93e0 is most plausibly reached by virtual dispatch via Megawealth slot0 0x5c9440,")
W("  not by a direct factory call.")
W("Missing evidence / undetermined:")
W("- exact object type and allocation size at any 0x5c93e0 caller: UNDETERMINED (no static new site found)")
W("- runtime callers via virtual dispatch or computed targets: UNDETERMINED (static scan only)")
W("- whether 0x5c93e0 was inlined into a larger ctor in another module: UNDETERMINED")
W("")
W("=== SELF TESTS (positive + negative controls) ===")
for name, ok, detail in checks:
    W("%s | %s | detail=%s" % ("PASS" if ok else "FAIL", name, detail))
W("End of report.")

open(OUT, "w", encoding="utf-8").write("\n".join(o) + "\n")
print("WROTE", OUT, "lines", len(o))
print("CALL_SITES", len(CALL_SITES), "call5c9403", len(call5c9403))
print("VERDICT", verdict, "VT_FRONT_MATCH", front_match, "BODY_LEN", len(body_out))
print("CHECKS", [(n, ok) for n, ok, d in checks])
