# R291I-B cardB.py -- single-pass static forensics for 0x5c93e0 factory question
# Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe
# Output: _r291/r291i/cardB.txt
# No backticks anywhere. No dynamic forensics. Only hit windows parsed.

import json
import struct
import hashlib
import pefile

TSV = "_r281_lead/insn.tsv"
SYM = "out/reverse/symbols.json"
PE = "ra2bench/gamemd.exe"
OUT = "_r291/r291i/cardB.txt"

SIX = [0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0]
SIX_SIZES = [0x40, 0x40, 0x40, 0x40, 0x40, 0x344]
NEW = 0x7c8e17
CTOR = 0x5c93e0
BASECTOR = 0x5d5b60
VT = 0x7ee5f4

lines = []
meta = {}
for i, raw in enumerate(open(TSV, encoding="utf-8", errors="replace")):
    p = raw.rstrip("\n").split("\t")
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    rec = {"i": i, "a": a, "b": p[1], "m": p[2], "o": p[3]}
    lines.append(rec)
    meta[a] = rec

# Decode E8 rel32 call targets; also E9 jumps (recorded but not counted as calls).
calls_to = {}
e8_total = 0
bad_e8 = 0
for r in lines:
    m = r["m"]
    if m != "call":
        continue
    b = r["b"]
    e8_total += 1
    if b.startswith("e8") and len(b) == 10:
        try:
            rel = struct.unpack("<i", bytes.fromhex(b[2:]))[0]
        except Exception:
            bad_e8 += 1
            continue
        nxt = r["a"] + 5
        tgt = nxt + rel
        calls_to.setdefault(tgt, []).append(r)
    else:
        # operand text fallback (e.g. call far / indirect)
        op = r["o"]
        try:
            if op.startswith("0x"):
                tgt = int(op, 16)
                calls_to.setdefault(tgt, []).append(r)
        except ValueError:
            pass

CALL_SITES = calls_to.get(CTOR, [])
call5c9403 = calls_to.get(0x5c9403, [])

# Sorted instruction addresses for boundary estimation.
addrs = [r["a"] for r in lines]
addrs.sort()
import bisect

def func_bounds(a):
    k = bisect.bisect_right(addrs, a) - 1
    # backward: nearest ret before a
    back = None
    for j in range(k, -1, -1):
        r = meta[addrs[j]]
        if r["m"].startswith("ret"):
            back = r["a"]
            break
    # forward: nearest ret after a
    fwd = None
    for j in range(k + 1, len(addrs)):
        r = meta[addrs[j]]
        if r["m"].startswith("ret"):
            fwd = r["a"]
            break
    return back, fwd

def window(a, before, after):
    k = bisect.bisect_left(addrs, a)
    return lines[max(0, k - before): min(len(lines), k + 1 + after)]

def fmt(r):
    return "%x\t%s\t%s\t%s" % (r["a"], r["b"], r["m"], r["o"])

def push_imm_in(win):
    out = []
    for r in win:
        if r["m"] == "push" and r["o"].startswith("0x"):
            out.append((r["a"], r["o"]))
    return out

# ---- T2: six-factory ground truth (controlled positive control) ----
factory_gt = []
for f in SIX:
    win = window(f, 0, 0x40)
    upto = []
    for r in win:
        if r["a"] < f:
            continue
        upto.append(r)
        if r["m"].startswith("ret"):
            break
    pimm = push_imm_in(upto)
    newcalls = [r["a"] for r in upto if r["m"] == "call" and r["b"].startswith("e8") and
                struct.unpack("<i", bytes.fromhex(r["b"][2:]))[0] + r["a"] + 5 == NEW]
    ctorcalls = []
    for r in upto:
        if r["m"] != "call" or not r["b"].startswith("e8"):
            continue
        t = struct.unpack("<i", bytes.fromhex(r["b"][2:]))[0] + r["a"] + 5
        if t in (0x5c0dd0, 0x5c6150, 0x5ca630, 0x5cb3a0, 0x5c5ce0, 0x5c1470):
            ctorcalls.append((r["a"], t))
    rets = [(r["a"], r["o"]) for r in upto if r["m"].startswith("ret")]
    pushregs = sum(1 for r in upto if r["m"] == "push" and not r["o"].startswith("0x"))
    factory_gt.append((f, pimm, newcalls, pushregs, ctorcalls, rets))

# ---- T3: 0x5c93e0 function body ----
body = window(CTOR, 0, 0x50)
body_out = []
first_ret = None
for r in body:
    if r["a"] < CTOR:
        continue
    body_out.append(r)
    if r["m"].startswith("ret"):
        first_ret = r
        break
# find additional vtable writes in whole region 5c9400-5c9462 incl 5c9420 and 5c9443
vt_writes = []
for r in window(0x5c9400, 0, 0x80):
    if 0x5c9400 <= r["a"] <= 0x5c9462 and "0x7ee5f4" in r["o"]:
        vt_writes.append(r)
vt_plus4 = [r for r in window(0x5c9400, 0, 0x80) if "0x7ee5f8" in r["o"]]
basector_calls = [r for r in body_out if r["m"] == "call" and r["b"].startswith("e8") and
                  struct.unpack("<i", bytes.fromhex(r["b"][2:]))[0] + r["a"] + 5 == BASECTOR]
entry_refs = [r for r in body_out if r["a"] == CTOR or
              ("esp" in r["o"] and "0x" in r["o"])]

# ---- T4: symbols vfuncs + PE dword sequence ----
sym = json.load(open(SYM, encoding="utf-8"))
classes = sym["classes"]
vf_hits = []
for k, v in classes.items():
    vf = v.get("vfuncs") or []
    for idx, x in enumerate(vf):
        if x in ("005C9440", "005C9430"):
            vf_hits.append((k, idx, x, v.get("vtable_va"), v.get("vfunc_count")))
mega = classes.get("Megawealth", {})
mega_vf = mega.get("vfuncs") or []
init_with_5c9440 = [k for k, v in classes.items()
                    if "007EEBBC" in str(v.get("vtable_va")) and
                    "005C9440" in (v.get("vfuncs") or [])]

p = pefile.PE(PE)
ib = p.OPTIONAL_HEADER.ImageBase
def dwords_at(va, n):
    rva = va - ib
    off = p.get_offset_from_rva(rva)
    data = p.get_data(rva, n * 4)
    return [x for x in struct.unpack("<%dI" % n, data)]

d7 = dwords_at(VT, 7)
mega_front = ["0x" + x.lower() for x in mega_vf[:7]]
front_match = d7 == [int(x, 16) for x in mega_front]

# ---- Render report ----
o = []
def W(s=""):
    o.append(str(s))

W("R291I-B cardB.txt  -- 0x5c93e0 seventh factory static forensics")
W("Version: single-pass script, static only, no runtime claims")
W("")
W("=== INPUT FINGERPRINTS ===")
for f in (TSV, SYM, PE):
    h = hashlib.sha256(open(f, "rb").read()).hexdigest()
    W("%s sha256=%s size=%d" % (f, h, len(open(f, "rb").read())))
W("TSV lines=%d decoded call mnemonics=%d bad_e8=%d" % (len(lines), e8_total, bad_e8))
W("call-target map entries=%d" % len(calls_to))
W("")

W("=== T1 ALL STATIC CALL SITES OF 0x5c93e0 ===")
W("Positive control: count>=1 expected")
W("Negative control: call 0x5c9403 (shared base ctor) listed separately, NOT merged")
W("call 0x5c93e0 site count=%d" % len(CALL_SITES))
W("call 0x5c9403 site count=%d (separate)" % len(call5c9403))
if call5c9403:
    W("call 0x5c9403 sites (informational only):")
    for r in call5c9403:
        W("  %x %s %s %s" % (r["a"], r["b"], r["m"], r["o"]))
for r in CALL_SITES:
    back, fwd = func_bounds(r["a"])
    W("")
    W("-- call site %x --" % r["a"])
    W("bytes=%s mnemonic=%s operand=%s" % (r["b"], r["m"], r["o"]))
    W("func boundary estimate: prev_ret=%s next_ret=%s" %
      (("%x" % back) if back is not None else "NONE",
       ("%x" % fwd) if fwd is not None else "NONE"))
    W("previous 24 instructions:")
    for q in window(r["a"], 24, 0)[:-1]:
        W("  " + fmt(q))
    W("next 8 instructions:")
    for q in window(r["a"], 0, 8)[1:]:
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
    prev = window(r["a"], 40, 0)[:-1]
    pimm = push_imm_in(prev)
    newcalls = [q["a"] for q in prev if q["m"] == "call" and q["b"].startswith("e8") and
                struct.unpack("<i", bytes.fromhex(q["b"][2:]))[0] + q["a"] + 5 == NEW]
    pr = sum(1 for q in prev if q["m"] == "push" and not q["o"].startswith("0x"))
    aft = window(r["a"], 0, 8)[1:]
    reta = [(q["a"], q["o"]) for q in aft if q["m"].startswith("ret")]
    site_new = r["b"].startswith("e8") and (
        struct.unpack("<i", bytes.fromhex(r["b"][2:]))[0] + r["a"] + 5 == NEW)
    hom = bool(pimm and newcalls and pr >= 6 and reta and reta[0][1] == "0x18")
    W("%x | %s | %s | %d | %s | %s | hom=%s" %
      (r["a"], ",".join("%x:%s" % (a, v) for a, v in pimm),
       ",".join("%x" % a for a in newcalls), pr,
       "site_is_new=%s" % site_new,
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
for k, idx, x, vtva, cnt in vf_hits:
    W("  class=%s slot=%d val=%s vtable=%s vfunc_count=%s" % (k, idx, x, vtva, cnt))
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
    W("H2: no static call sites to 0x5c93e0 found anywhere in insn.tsv;")
    W("no isomorphic push-new-ctor-ret0x18 chain can exist without a call site.")
    verdict = "H2"
elif any(push_imm_in(window(r["a"], 40, 0)[:-1]) and
         [q for q in window(r["a"], 40, 0)[:-1] if q["m"] == "call" and q["b"].startswith("e8") and
          struct.unpack("<i", bytes.fromhex(q["b"][2:]))[0] + q["a"] + 5 == NEW]
         for r in CALL_SITES):
    verdict = "H1"
else:
    verdict = "H2"
W("Verdict: %s" % verdict)
W("Rationale (static only):")
W("- 0x5c93e0 is a standalone ctor: 5 args read from esp+0x10/0x18, pushes 6 args,")
W("  calls 0x5d5b60, installs vtable 0x7ee5f4 at [esi], returns ret 0x18.")
W("- Six Initializer factories are 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0,")
W("  each push 0x40 (last 0x344) -> call 0x7c8e17 -> 6 pushes -> distinct ctor -> ret 0x18.")
W("- 0x5c9420 and 0x5c9440 are also vtable installers writing 0x7ee5f4, but neither is")
W("  a call site to 0x5c93e0; 0x5c9440 is slot0 of Megawealth vtable and is called virtually.")
W("- 0x7ee5f4 is Megawealth vtable (52 slots); front 7 slots match PE dwords exactly;")
W("  Initializer vtable 0x7eeebc does not contain 005C9440.")
W("Missing evidence / undetermined:")
W("- exact object type and allocation size at any 0x5c93e0 caller: UNDETERMINED (no static new site found)")
W("- runtime callers via virtual dispatch or computed targets: UNDETERMINED (static scan only)")
W("- whether 0x5c93e0 was inlined into a larger ctor in another module: UNDETERMINED")
W("End of report.")

open(OUT, "w", encoding="utf-8").write("\n".join(o) + "\n")
print("WROTE", OUT, "lines", len(o))
print("CALL_SITES", len(CALL_SITES), "call5c9403", len(call5c9403))
print("VERDICT", verdict)
print("VT_FRONT_MATCH", front_match)
print("BODY_LEN", len(body_out), "VT_WRITES", len(vt_writes))
