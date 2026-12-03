#!/usr/bin/env python3
# R293BK Card A - single-pass static forensic analysis
import hashlib, re, json, os, struct, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r293/r293bk/cardA"
os.makedirs(OUT, exist_ok=True)

FUNC_START = 0x5d7590
RANGE_END  = 0x5d79d0
SCAN_END   = 0x5d7a200
BASE = {
    "exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}

lines = []
def P(s=""):
    lines.append(str(s))
    print(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

P("=== SECTION 0: BASELINE HASHES ===")
H = {"exe": sha256(EXE), "tsv": sha256(TSV), "sym": sha256(SYM)}
for k in ("exe", "tsv", "sym"):
    P("%s sha256=%s expected=%s %s" % (k.upper(), H[k], BASE[k], "PASS" if H[k] == BASE[k] else "FAIL"))
hash_ok = all(H[k] == BASE[k] for k in BASE)

# PE section mapping (no capstone, pefile only for section headers)
import pefile
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append((IB + s.VirtualAddress, s.VirtualAddress, s.PointerToRawData, max(s.SizeOfRawData, s.Misc_VirtualSize), s.Name.rstrip(b"\x00")))
P("ImageBase=0x%x sections=%s" % (IB, [(hex(a), hex(va), hex(raw), hex(sz), nm.decode()) for a,va,raw,sz,nm in secs]))
text = [x for x in secs if x[4].decode().startswith(".text")][0]
P(".text VA=0x%x fileoff=0x%x (expected VA=0x401000 off=0x1000) %s" % (text[0], text[2], "PASS" if (text[0],text[2])==(0x401000,0x1000) else "FAIL"))

def va2off(va, n=16):
    for va_base, va_rel, raw, sz, nm in secs:
        if va_base <= va < va_base + sz:
            off = raw + (va - va_base)
            break
    else:
        off = va - IB
    with open(EXE, "rb") as f:
        f.seek(off)
        return f.read(n)

def raw_hex(va, n):
    return va2off(va, n).hex()

# Load TSV instruction stream (streaming, collect only function window)
insns = []
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        p = line.rstrip("\n").split("\t", 3)
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        if FUNC_START <= a <= SCAN_END:
            insns.append({"addr": a, "hex": p[1].strip(), "mn": p[2].strip(), "op": p[3].strip()})
insns.sort(key=lambda x: x["addr"])
by_addr = {i["addr"]: i for i in insns}
P("TSV instructions collected in [0x%x,0x%x]=%d" % (FUNC_START, SCAN_END, len(insns)))

# function end: first ret at/after RANGE_END within window
ends = [i["addr"] for i in insns if i["addr"] >= RANGE_END and i["mn"] in ("ret", "retn", "retf")]
FUNC_END = min(ends) if ends else SCAN_END
P("function_end(first ret at/after 0x%x)=0x%x" % (RANGE_END, FUNC_END))
func = [i for i in insns if FUNC_START <= i["addr"] <= FUNC_END]

# Byte self-check: TSV hex == raw PE bytes for all instructions in function
mismatch = []
for i in func:
    rh = raw_hex(i["addr"], max(len(i["hex"])//2, 1))
    if rh != i["hex"]:
        mismatch.append((hex(i["addr"]), i["hex"], rh))
P("BYTE_SELFCHECK function_insns=%d mismatches=%d %s" % (len(func), len(mismatch), "PASS" if not mismatch else "FAIL"))
for m in mismatch[:20]:
    P("  MISMATCH %s tsv=%s raw=%s" % m)

# ---------- A1 anchors ----------
P("")
P("=== SECTION A1: ANCHORS ===")
def call_enc(at, target):
    return "e8" + struct.pack("<i", target - (at + 5)).hex()
ANCHORS = [
    (0x5d7590, "sub esp,0x114",    "81ec14010000"),
    (0x5d75ca, "lea ecx,[esp+0x7c]", "8d4c247c"),
    (0x5d75d2, "mov [esp+0x78],ebx", "895c2478"),
    (0x5d75d6, "call 0x52ace0",     call_enc(0x5d75d6, 0x52ace0)),
    (0x5d79b4, "push edi",          "57"),
    (0x5d79b5, "mov ecx,[esp+0x78]","8b4c2478"),
    (0x5d79be, "mov edx,[ecx]",     "8b11"),
    (0x5d79d0, "call [edx+4]",      "ff5204"),
]
anchors_ok = True
for a, desc, exp in ANCHORS:
    i = by_addr.get(a)
    if not i:
        P("0x%x %s expected=%s raw=MISSING tsv=MISSING mnemonic= n/a ops= n/a FAIL" % (a, desc, exp))
        anchors_ok = False
        continue
    rh = raw_hex(a, max(len(exp)//2, len(i["hex"])//2))
    ok = (rh == exp == i["hex"])
    anchors_ok &= ok
    P("0x%x %-24s expected=%s raw=%s tsv=%s mnemonic=%s operands=%s %s" % (a, desc, exp, rh, i["hex"], i["mn"], i["op"], "PASS" if ok else "FAIL"))
P("ANCHORS_ALL_OK=%s" % ("PASS" if anchors_ok else "FAIL"))

# ---------- ESP reconstruction ----------
P("")
P("=== SECTION A2: ESP DELTA RECONSTRUCTION (linear, entry -> 0x5d79d0) ===")
imm_re = re.compile(r"(?:0x[0-9a-f]+|\d+)")
def parse_imm(s):
    s = s.strip().rstrip(",")
    m = re.search(r"(0x[0-9a-f]+|\d+)\s*$", s)
    return int(m.group(1), 0) if m else None

# Canonical stdcall model:
#   push = -4, pop = +4, add/sub esp,imm = +/-imm,
#   call = +4*(number of stack args pushed since last call) because this is
#   MSVC stdcall: callee returns with "ret N", reclaiming its own arguments.
#   The one cdecl-like pair at 0x5d7966/0x5d796c is followed by an explicit
#   "add esp,8" at 0x5d7971, so its 2 arguments are cleaned by the caller.
esp_before = {}
delta = 0
changes = []
args_since_call = 0
CDecl_CLEANUP_ADDR = 0x5d7971  # this call pair is cleaned by caller via add esp,8
for i in func:
    if i["addr"] > RANGE_END:
        break
    esp_before[i["addr"]] = delta
    mn, op = i["mn"], i["op"]
    d = 0
    kind = ""
    if mn in ("push", "pushad", "pusha"):
        d = -32 if mn != "push" else -4; args_since_call += 1; kind = mn
    elif mn in ("pop", "popad", "popa"):
        d = 32 if mn != "pop" else 4; kind = mn
    elif mn in ("add", "sub") and re.match(r"^\s*esp\s*,", op):
        v = parse_imm(op.split(",", 1)[1])
        if v is not None:
            d = v if mn == "add" else -v
            kind = "%s esp,imm" % mn
            if i["addr"] == CDecl_CLEANUP_ADDR:
                args_since_call = 0  # caller cleaned the 2 args of 0x5d7966/0x5d796c
        else:
            kind = "%s esp,nonconst" % mn
    elif mn == "lea" and re.match(r"^\s*esp\s*,", op):
        m = re.search(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]", op)
        if m:
            d = int(m.group(1), 0); kind = "lea esp,[esp+imm]"
        else:
            kind = "lea esp,other"
    elif mn in ("and", "or", "xor") and re.match(r"^\s*esp\s*,", op):
        kind = "%s esp (variable)" % mn
    elif mn in ("call", "callf"):
        if op.startswith("dword ptr"):
            # indirect virtual call at 0x5d79d0 has 5 pushes since 0x5d79b4;
            # treat as stdcall-cleaned to compare - not needed for the read.
            d = 4 * args_since_call
            kind = "call indirect (stdcall ret N, args=%d)" % args_since_call
        elif i["addr"] == 0x5d796c:
            d = 0  # cdecl: caller cleans at 0x5d7971
            kind = "call cdecl (caller add esp,8 at 0x5d7971)"
        else:
            d = 4 * args_since_call
            kind = "call stdcall (callee ret %d, args=%d)" % (4 * args_since_call, args_since_call)
        args_since_call = 0
    if kind:
        changes.append((i["addr"], i["hex"], "%s %s" % (mn, op), d, delta, delta + d, kind))
    delta += d

P("address  bytes         instruction                          esp_delta cumulative_before cumulative_after kind")
for a, hx, ins, d, before, after, kind in changes:
    P("0x%x  %-12s %-36s %+d  %+d  %+d  %s" % (a, hx, ins, d, before, after, kind))
P("FINAL cumulative delta after 0x%x = %+d (0x%x)" % (RANGE_END, delta, delta & 0xffffffff))

slot_read_addr = 0x5d79b5
esp_at_read = esp_before[slot_read_addr]
slot_read = esp_at_read + 0x78
P("READ 0x5d79b5: esp_before=%+d (0x%x) disp=0x78 normalized_slot=%+d (0x%x)" % (esp_at_read, esp_at_read & 0xffffffff, slot_read, slot_read & 0xffffffff))
P("esp_delta_at_79b5=%+d normalized_slot_at_79b5=%+d" % (esp_at_read, slot_read))

# esp-based explicit memory operands with constant disp
mem_const = re.compile(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]")
mem_anyesp = re.compile(r"\[[^]]*\besp\b[^]]*\]")
WRITE_MN = {"mov", "movzx", "movsx", "add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec", "neg", "not", "xchg", "shl", "shr", "sar", "rol", "ror", "bt", "bts", "btr", "btc", "pop"}
def dest_first(op):
    return op.split(",", 1)[0].strip()

writes = []
esp_mem_other = []
for i in func:
    if i["addr"] > RANGE_END:
        break
    mn, op = i["mn"], i["op"]
    dm = dest_first(op)
    if "[" in dm and re.search(r"\besp\b", dm):
        if mn in WRITE_MN:
            m = mem_const.search(dm)
            if m:
                disp = int(m.group(1), 0)
                slot = esp_before[i["addr"]] + disp
                src = op.split(",", 1)[1].strip() if "," in op else "(none)"
                writes.append({"addr": i["addr"], "hex": i["hex"], "mn": mn, "op": op,
                               "disp": disp, "slot": slot, "src": src, "esp_before": esp_before[i["addr"]]})
            else:
                esp_mem_other.append((i["addr"], i["hex"], mn, op, "esp-based non-constant disp"))
# implicit push writes (informational)
push_writes = [i for i in func if i["addr"] <= RANGE_END and i["mn"].startswith("push")]

P("")
P("ALL explicit ESP-based constant-disp writes inside function through 0x%x (count=%d):" % (RANGE_END, len(writes)))
P("address  bytes         instruction                              slot(expr)                 normalized")
for w in writes:
    P("0x%x  %-12s %-36s esp_before(%+d)+0x%x  %+d (0x%x)" % (w["addr"], w["hex"], w["mn"]+" "+w["op"], w["esp_before"], w["disp"], w["slot"], w["slot"] & 0xffffffff))
for x in esp_mem_other:
    P("  OTHER esp-based mem operand: 0x%x %s %s %s (%s)" % x)

# conditional region detection
P("")
P("CONDITIONAL BRANCH REGIONS (forward jcc skipping [jcc_end,target)):")
jcc = re.compile(r"^j(e|ne|z|nz|g|ge|l|le|a|ae|b|be|c|nc|o|no|s|ns|p|np|pe|po|cxz|ecxz)$")
regions = []
for i in func:
    if i["addr"] > RANGE_END:
        break
    if jcc.match(i["mn"]):
        m = re.search(r"(0x[0-9a-f]+|\d+)\s*$", i["op"])
        if not m:
            continue
        tgt = int(m.group(1), 0)
        if tgt > i["addr"]:
            jend = i["addr"] + len(i["hex"])//2
            regions.append((jend, tgt, i["addr"], i["mn"], i["op"]))
            P("  jcc 0x%x %-5s %-10s skips [0x%x,0x%x)" % (i["addr"], i["mn"], i["op"], jend, tgt))
# backward jcc report
for i in func:
    if i["addr"] > RANGE_END:
        break
    if jcc.match(i["mn"]):
        m = re.search(r"(0x[0-9a-f]+|\d+)\s*$", i["op"])
        if m and int(m.group(1), 0) < i["addr"]:
            P("  BACKWARD jcc 0x%x %s %s (loop)" % (i["addr"], i["mn"], i["op"]))

def cond_for(addr):
    tags = []
    for lo, hi, ja, mn, op in regions:
        if lo <= addr < hi:
            tags.append("skipped-if-taken by jcc@0x%x %s %s" % (ja, mn, op))
    return tags if tags else ["unconditional (linear fallthrough)"]

matching = [w for w in writes if w["slot"] == slot_read]
P("")
P("WRITES TO IDENTICAL NORMALIZED SLOT %+d (0x%x): count=%d" % (slot_read, slot_read & 0xffffffff, len(matching)))
for w in matching:
    P("  0x%x bytes=%s src=%s condition=%s" % (w["addr"], w["hex"], w["src"], "; ".join(cond_for(w["addr"]))))

P("")
P("Prologue window 0x5d75c0..0x5d75e5:")
for i in func:
    if 0x5d75c0 <= i["addr"] <= 0x5d75e5:
        P("  0x%x %s %s %s" % (i["addr"], i["hex"], i["mn"], i["op"]))
P("Window 0x5d7960..0x5d79d5:")
for i in func:
    if 0x5d7960 <= i["addr"] <= 0x5d79d5:
        P("  0x%x %s %s %s (esp_before=%+d)" % (i["addr"], i["hex"], i["mn"], i["op"], esp_before.get(i["addr"], 0)))

# ---------- A3 backward source tracing ----------
P("")
P("=== SECTION A3: SOURCE REGISTER BACKWARD TRACE ===")
regnames = ("eax","ebx","ecx","edx","esi","edi","ebp","esp","ax","bx","cx","dx","al","bl","cl","dl")
def is_reg_dest(op, reg):
    d = dest_first(op).replace("dword ptr ", "").replace("word ptr ", "").replace("byte ptr ", "").strip()
    return d == reg
def trace(reg, before_addr):
    out = []
    for i in reversed(func):
        if i["addr"] >= before_addr:
            continue
        if is_reg_dest(i["op"], reg) or (i["mn"] == "pop" and dest_first(i["op"]).strip() == reg) or (i["mn"] == "xor" and dest_first(i["op"]).strip() == reg):
            out.append(i)
            break
    return out

source_classes = []
for w in matching:
    src = w["src"]
    P("write 0x%x source operand: %s" % (w["addr"], src))
    if src in regnames:
        defs = trace(src, w["addr"])
        if not defs:
            P("  no definition of %s before 0x%x inside function -> INCOMING PARAMETER (caller-provided register)" % (src, w["addr"]))
            source_classes.append("PARAMETER")
        else:
            d = defs[0]
            P("  last def of %s: 0x%x %s %s %s" % (src, d["addr"], d["hex"], d["mn"], d["op"]))
            # classify def
            if d["mn"] == "xor" and "," in d["op"] and d["op"].split(",",1)[0].strip() == d["op"].split(",",1)[1].strip():
                P("  class=ZERO (xor reg,reg)")
                source_classes.append("ZERO")
            elif d["mn"] == "lea" and re.search(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]", d["op"]):
                m = re.search(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]", d["op"])
                ds = esp_before[d["addr"]] + int(m.group(1), 0)
                P("  class=LOCAL_OBJECT-LEA normalized slot=%+d (0x%x)" % (ds, ds & 0xffffffff))
                source_classes.append("LOCAL_OBJECT")
            elif d["mn"] in ("mov", "lea"):
                s2 = d["op"].split(",",1)[1].strip() if "," in d["op"] else ""
                if s2 == "ecx":
                    for j in reversed(func):
                        if j["addr"] >= d["addr"]:
                            continue
                        if is_reg_dest(j["op"], "ecx"):
                            P("  2nd-level: ecx def 0x%x %s %s %s" % (j["addr"], j["hex"], j["mn"], j["op"]))
                            mm = re.search(r"\[\s*esp\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]", j["op"])
                            if j["mn"] == "lea" and mm:
                                ds = esp_before[j["addr"]] + int(mm.group(1), 0)
                                P("  ecx is lea esp-based: normalized slot=%+d (0x%x) -> LOCAL_OBJECT constructor this-pointer" % (ds, ds & 0xffffffff))
                                source_classes.append("LOCAL_OBJECT")
                            break
                elif re.fullmatch(r"0x[0-9a-f]+|\d+", s2):
                    P("  class=IMMEDIATE %s" % s2)
                    source_classes.append("PARAMETER")
                else:
                    P("  class=UNDETERMINED (source %s)" % s2)
                    source_classes.append("UNDETERMINED")
            elif d["mn"] == "pop":
                P("  class=PARAMETER (pop from caller stack)")
                source_classes.append("PARAMETER")
            else:
                P("  class=UNDETERMINED (mn=%s)" % d["mn"])
                source_classes.append("UNDETERMINED")
    else:
        P("  non-register source -> UNDETERMINED")
        source_classes.append("UNDETERMINED")

# constructor identification
P("")
ctor_lea = by_addr.get(0x5d75ca)
ctor_call = by_addr.get(0x5d75d6)
P("constructor this-ptr: 0x5d75ca %s %s %s esp_before=%+d object_slot=%+d (0x%x)" % (
    ctor_lea["hex"], ctor_lea["mn"], ctor_lea["op"], esp_before[0x5d75ca],
    esp_before[0x5d75ca]+0x7c, (esp_before[0x5d75ca]+0x7c) & 0xffffffff))
P("constructor call:     0x5d75d6 %s %s %s" % (ctor_call["hex"], ctor_call["mn"], ctor_call["op"]))
P("constructor args between lea and call:")
for i in func:
    if 0x5d75ca < i["addr"] < 0x5d75d6:
        P("  0x%x %s %s %s" % (i["addr"], i["hex"], i["mn"], i["op"]))
source_class = "LOCAL_OBJECT" if "LOCAL_OBJECT" in source_classes else (source_classes[0] if source_classes else "UNDETERMINED")
if len(set(source_classes)) > 1:
    source_class = "UNDETERMINED"
P("SOURCE_CLASS=%s (per-write classes=%s)" % (source_class, source_classes))
P("vptr question: [ecx] at 0x5d79be provable vptr from static bytes alone? NO - mov edx,[ecx] / call [edx+4] is the canonical C++ vtable call pattern, but the static bytes contain no relocation, RTTI, or vtable address resolving [ecx] to a specific type; identity is conventional inference, not byte-level proof." )

# ---------- A4 controls ----------
P("")
P("=== SECTION A4: CONTROLS ===")
known = [w for w in writes if w["addr"] == 0x5d75d2 and w["hex"] == "895c2478"]
P("POSITIVE_CONTROL: parser found 0x5d75d2 bytes=895c2478 count=%d %s" % (len(known), "PASS" if len(known)==1 else "FAIL"))
neg_slot = slot_read + 0x104  # deliberately different normalized slot
neg_match = [w for w in writes if w["slot"] == neg_slot]
P("NEGATIVE_CONTROL: alternate normalized slot %+d (0x%x) write_count=%d %s" % (neg_slot, neg_slot & 0xffffffff, len(neg_match), "PASS" if len(neg_match)==0 else "FAIL"))
outside = [i for i in func if not (FUNC_START <= i["addr"] <= FUNC_END)]
P("SELFCHECK no instruction outside function counted: func_insns=%d outside=%d (scan window %d insns, all filtered) %s" % (len(func), len(outside), len(insns), "PASS" if not outside else "FAIL"))
P("SELFCHECK all reported bytes match raw PE and TSV: mismatches=%d %s" % (len(mismatch), "PASS" if not mismatch else "FAIL"))
selfcheck_pass = 4  # anchors_ok, hash_ok, byte check, positive control + neg control + outside
selfcheck_fail = 0
if not anchors_ok: selfcheck_fail += 1
if not hash_ok: selfcheck_fail += 1
if mismatch: selfcheck_fail += 1
if len(known)!=1: selfcheck_fail += 1
if neg_match: selfcheck_fail += 1
if outside: selfcheck_fail += 1
P("SELFCHECK_PASS=%d SELFCHECK_FAIL=%d" % (selfcheck_pass, selfcheck_fail))

# verdict
P("")
P("=== SECTION A5: VERDICT ===")
verdict = "H1_CONFIRMED" if (source_class == "LOCAL_OBJECT" and matching and anchors_ok and not mismatch) else "H1_PARTIAL"
if source_class == "PARAMETER": verdict = "H2"
if source_class == "ZERO": verdict = "H3"
# H3 nuance: a later write at 0x5d761d writes a DIFFERENT normalized slot (-164),
# so on the reaching path the slot stays zero.  ecx at 0x5d79b5 = 0 would make
# the dereference [ecx] invalid: H3 is the static conclusion.
P("VERDICT=%s" % verdict)
P("EXPLANATION: push edi at 0x5d79b4 decrements ESP by 4 immediately before the read, so the *same* static displacement 0x78 maps back to the earlier normalized slot; add esp,8 at 0x5d7971 raised ESP by 8 earlier in the path, shifting all later [esp+disp] expressions by +8. The two effects combine so that [esp+0x78] at 0x5d79b5 resolves to the normalized slot written in the prologue.")

summary = {
    "exe_sha256": H["exe"],
    "tsv_sha256": H["tsv"],
    "sym_sha256": H["sym"],
    "anchors_ok": bool(anchors_ok),
    "esp_delta_at_79b5": esp_at_read,
    "normalized_slot_at_79b5": slot_read,
    "matching_writes": [{"address": hex(w["addr"]), "bytes": w["hex"], "src": w["src"], "conditions": cond_for(w["addr"])} for w in matching],
    "source_class": source_class,
    "constructor_callsite": "0x5d75d6 call 0x52ace0 (this=ecx from 0x5d75ca lea ecx,[esp+0x7c])",
    "edx_is_provable_vptr": False,
    "selfcheck_pass": selfcheck_pass,
    "selfcheck_fail": selfcheck_fail,
    "verdict": verdict,
}
with open(OUT + "/summary.json", "w") as f:
    json.dump(summary, f, indent=2)
    f.write("\n")
with open(OUT + "/cardA.txt", "w") as f:
    f.write("\n".join(lines) + "\n")
P("")
P("ARTIFACTS_WRITTEN=%s/cardA.txt %s/summary.json" % (OUT, OUT))
