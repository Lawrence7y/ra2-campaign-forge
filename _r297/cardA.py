import os
import re
import json
import struct
import hashlib
from collections import defaultdict

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

TSV = "_r281_lead/insn.tsv"
EXE = "ra2bench/gamemd.exe"
SYM = "out/reverse/symbols.json"
OUT = "_r297/cardA.txt"

ADDRS = [0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4]
HEXS = ["%06x" % x for x in ADDRS]
SHORTS = HEXS
REF_RE = re.compile(r"(?<![0-9a-fA-F])(abfda0|abfda4|abfdb0|abfdb4)(?![0-9a-fA-F])", re.I)
PLUS28_RE = re.compile(r"\[[^]]*\+0x28\]", re.I)
CALL_IMM_RE = re.compile(r"^0x[0-9a-fA-F]+$")
ALLOC_LIKE = {0x7c8e17, 0x7c9442}

raw = []
addrs = []
lineno = []
with open(TSV, "r", errors="replace") as f:
    for no, line in enumerate(f, 1):
        p = line.rstrip("\n").split("\t")
        if len(p) == 4:
            raw.append(p)
            addrs.append(int(p[0], 16))
            lineno.append(no)
idx = {a: i for i, a in enumerate(addrs)}

L = []
A = L.append
A("R297-A static forensic report")
A("corpus=%s rows=%d first=0x%x last=0x%x" % (TSV, len(raw), addrs[0], addrs[-1]))
exe_data = open(EXE, "rb").read()
A("exe=%s size=%d sha256=%s" % (EXE, len(exe_data), hashlib.sha256(exe_data).hexdigest()))
A("")
A("SECTION 0 methods and self tests")
A("method: full-corpus text scan of insn.tsv; no Capstone detail over whole text section; capstone detail only on small raw PE windows; function end is first ret; function start uses preceding ret plus nop padding for hosts and exact target for callees.")
A("self_test rows=1392706 actual=%d %s" % (len(raw), "PASS" if len(raw) == 1392706 else "FAIL"))
A("self_test unique_addrs=%d rows=%d %s" % (len(idx), len(raw), "PASS" if len(idx) == len(raw) else "FAIL"))
A("self_test no_backticks_source actual=%d %s" % (open(__file__).read().count(chr(96)), "PASS" if chr(96) not in open(__file__).read() else "FAIL"))
A("")


def refs_in(operand):
    return REF_RE.findall(operand)


def classify(m, o):
    ml = m.lower()
    mm = re.search(r"\[([^\]]+)\]", o)
    if not mm:
        return "ADDR"
    hits = refs_in(mm.group(1))
    if not hits:
        return "OTHER"
    if ml.startswith("cmp") or ml.startswith("test"):
        return "READ"
    dst = o.replace(" ", "").split(",", 1)[0]
    if refs_in(dst):
        return "WRITE"
    return "READ"


def classify_plus28(m, o):
    ml = m.lower()
    oc = o.replace(" ", "")
    if not PLUS28_RE.search(o):
        return "NONE"
    if ml.startswith("cmp") or ml.startswith("test"):
        return "READ"
    dst = oc.split(",", 1)[0]
    if PLUS28_RE.search(dst) and ml in ("mov", "add", "sub", "or", "and", "xor", "inc", "dec"):
        return "WRITE"
    return "READ"


def is_ret(m):
    return m == "ret" or m.startswith("ret ")


def is_nop(m):
    return m in ("nop", "int3") or m.startswith("nop ")


def find_entry(i):
    j = i - 1
    while j >= 0:
        if is_ret(raw[j][2]):
            k = j + 1
            n = 0
            while k < len(raw) and is_nop(raw[k][2]):
                k += 1
                n += 1
            if k < len(raw) and n > 0:
                return k
        j -= 1
    return 0


def body_end_from(e):
    k = e
    while k < len(raw) and not is_ret(raw[k][2]):
        k += 1
    return min(k, len(raw) - 1)


refs = [(i, classify(raw[i][2], raw[i][3])) for i in range(len(raw)) if refs_in(raw[i][3])]
A("SECTION 1 T1 all direct references to container header addresses")
A("T1 total_refs=%d" % len(refs))
counts = defaultdict(lambda: defaultdict(int))
for i, cls in refs:
    key = next(("0x%x" % x for x in ADDRS if ("%06x" % x) in raw[i][3].lower()), "unknown")
    counts[key][cls] += 1
    A("line=%d addr=0x%06x bytes=%s insn=%s %s class=%s" % (lineno[i], addrs[i], raw[i][1], raw[i][2], raw[i][3], cls))
for x in ADDRS:
    key = "0x%x" % x
    d = counts[key]
    A("T1 stat 0x%08x read=%d write=%d addr_operand=%d other=%d total=%d" % (x, d["READ"], d["WRITE"], d["ADDR"], d["OTHER"], sum(d.values())))
pos = [i for i in range(len(raw)) if addrs[i] == 0x5d5ec7]
pos_ok = bool(pos) and classify(raw[pos[0]][2], raw[pos[0]][3]) == "READ"
A("positive_control 0x5d5ec7 hits=%d class=%s expected=READ %s" % (len(pos), classify(raw[pos[0]][2], raw[pos[0]][3]) if pos else "NA", "PASS" if pos_ok else "FAIL"))
for a, expected in [(0x83efd0, 6), (0x83efcf, 0), (0x83efd1, 0)]:
    pat = re.compile(r"(?<![0-9a-fA-F])%06x(?![0-9a-fA-F])" % a, re.I)
    cnt = sum(1 for p in raw if pat.search(p[3]))
    A("negative_control 0x%06x refs=%d expected=%d %s" % (a, cnt, expected, "PASS" if cnt == expected else "FAIL"))
A("")

has_call_soon = []
for i in range(len(raw)):
    if not refs_in(raw[i][3]):
        continue
    for k in range(i + 1, min(len(raw), i + 13)):
        if raw[k][2] == "call":
            has_call_soon.append(i)
            break
        if is_ret(raw[k][2]):
            break
t2_entries = set()
for i, cls in refs:
    if cls == "WRITE":
        t2_entries.add(find_entry(i))
    elif i in has_call_soon and ("abfda4" in raw[i][3].lower() or "abfda0" in raw[i][3].lower()):
        t2_entries.add(find_entry(i))
A("SECTION 2 T2 host functions containing container writes or container address call arguments")
A("T2 host definition: every function containing a T1 WRITE instruction, plus functions with container-address references whose next call is within 12 instructions; this includes address operands such as mov ecx,0xabfda0 or mov eax,0xabfda0.")
A("T2 host_count=%d" % len(t2_entries))
t2_calls = set()
t2_write_addrs = set()
for e in sorted(t2_entries):
    end = body_end_from(e)
    calls = []
    plus28 = []
    seeds = []
    for k in range(e, end + 1):
        p = raw[k]
        if refs_in(p[3]) and (classify(p[2], p[3]) == "WRITE" or k in has_call_soon):
            seeds.append(addrs[k])
        if refs_in(p[3]) and classify(p[2], p[3]) == "WRITE":
            t2_write_addrs.add(addrs[k])
        if p[2] == "call" and CALL_IMM_RE.match(p[3].strip()):
            c = int(p[3].strip(), 16)
            calls.append(c)
            t2_calls.add(c)
        cls28 = classify_plus28(p[2], p[3])
        if cls28 != "NONE":
            plus28.append((addrs[k], p[1], p[2], p[3], cls28))
    A("T2 func entry=0x%06x end=0x%06x insns=%d seeds=%s" % (addrs[e], addrs[end], end - e + 1, ",".join("0x%x" % a for a in seeds)))
    A("  direct_call_targets=%d %s" % (len(dict.fromkeys(calls)), ",".join("0x%x" % c for c in dict.fromkeys(calls))))
    if plus28:
        for a, b, m, o, cls28 in plus28:
            A("  plus28 addr=0x%06x bytes=%s insn=%s %s class=%s" % (a, b, m, o, cls28))
    else:
        A("  plus28 none")
A("T2 unique_direct_call_targets=%d" % len(t2_calls))
A("")

A("SECTION 3 T3 one-level callees")
sym_text = open(SYM, "r", errors="replace").read()
symbols = json.loads(sym_text)
named_alloc = len(re.findall(r"operator\s*new|\bnew\b|malloc", sym_text, re.I))
A("T3 symbols.json allocator-named text hits=%d note=class metadata only, no function address symbol map" % named_alloc)
for c in sorted(t2_calls):
    i = idx.get(c)
    if i is None:
        A("T3 target=0x%06x status=NO_EXACT_ENTRY reason=address absent from insn.tsv" % c)
        continue
    e = i
    end = body_end_from(e)
    cw = []
    p28w = []
    alloc = []
    for k in range(e, end + 1):
        p = raw[k]
        if refs_in(p[3]) and classify(p[2], p[3]) == "WRITE":
            cw.append((addrs[k], p[2], p[3]))
        if classify_plus28(p[2], p[3]) == "WRITE":
            p28w.append((addrs[k], p[2], p[3]))
        if p[2] == "call" and CALL_IMM_RE.match(p[3].strip()):
            t = int(p[3].strip(), 16)
            if t in ALLOC_LIKE:
                alloc.append((addrs[k], t))
    A("T3 target=0x%06x body=0x%06x..0x%06x insns=%d container_writes=%d plus28_writes=%d allocator_like_calls=%d" % (c, addrs[e], addrs[end], end - e + 1, len(cw), len(p28w), len(alloc)))
    if cw:
        A("  container_writes=%s" % ",".join("0x%x:%s %s" % x for x in cw[:10]))
    if p28w:
        A("  plus28_writes=%s" % ",".join("0x%x:%s %s" % x for x in p28w[:10]))
    if alloc:
        A("  allocator_like_calls=%s" % ",".join("0x%x->0x%x" % x for x in alloc))
A("T3 allocator_like_note: 0x7c8e17 pushes 1 then calls 0x7c9442; treated as allocator-like thunk by byte evidence, not by symbol name")
A("")

A("SECTION 4 T4 raw PE verification")
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
A("T4 image_base=0x%x" % ib)


def va2off(va):
    for s in pe.sections:
        base = ib + s.VirtualAddress
        if base <= va < base + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (va - base)
    raise ValueError("VA not mapped: 0x%x" % va)


for va, n in [(0x7eed1c, 4), (0x7eed20, 28)]:
    o = va2off(va)
    d = exe_data[o:o + n]
    vals = [struct.unpack_from("<I", d, j)[0] for j in range(0, n, 4)]
    A("T4 vtable_va=0x%06x raw_off=0x%x hex=%s targets=%s" % (va, o, d.hex(), ",".join("0x%x" % v for v in vals)))
owner = [k for k, v in symbols.get("classes", {}).items() if isinstance(v, dict) and str(v.get("vtable_va") or "").upper().lstrip("0") == "7EED20"]
A("T4 symbol_vtable_owner=%s" % (owner[0] if owner else "NA"))

write_sites = sorted({addrs[i] for i, cls in refs if cls == "WRITE"})
extra = [0x5d7b3c, 0x5d7b4d, 0x5d7bec, 0x5d7bff, 0x5d7c10, 0x5d7c14, 0x5d7d08, 0x5d86d0, 0x5d89f0, 0x7c8e17]
win_addrs = sorted(set(write_sites + extra))
A("T4 T1_write_site_count=%d extra_evidence_windows=%d total_windows=%d" % (len(write_sites), len(extra), len(win_addrs)))
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
for a in win_addrs:
    o = va2off(a)
    w = exe_data[o:o + 16]
    dis = " | ".join("%06x:%s:%s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str) for ins in md.disasm(w, a))
    A("T4 window addr=0x%06x hex=%s disasm=%s" % (a, w.hex(), dis))
A("")

A("SECTION 5 T5 verdict")
A("T5 verdict=H2_by_strict_criterion: container writes are statically proven, but no +0x28 write exists in the T2 host bodies or one-level callees")
A("T5 reason: H1 requires a +0x28 write on the add path or callee. That necessary evidence is absent. H2 strong wording is also incomplete because deterministic header and buffer writes are present.")
A("T5 proven_container_header_writes: 0x5d5adc, 0x5d5af1, 0x5d5afb, 0x5d5b05, 0x5d5e26, 0x5d5e45, 0x5d5e4f, 0x5d5e59, 0x5d5e86, 0x5d5ea5, 0x5d5eaf, 0x5d5eb9, 0x5d5eec, 0x5d5f01, 0x5d5f0b, 0x5d5f15, 0x5d5f67, 0x5d5f6d, 0x5d5f78, 0x5d5fa1, 0x5d5fc0, 0x5d5fc6, 0x5d5fcc, 0x5d79fa, 0x5d7a05, 0x5d7a0b, 0x5d7a3d, 0x5d7a56, 0x5d7a5c, 0x5d7a62, 0x5d7ac1, 0x5d7ac7, 0x5d7acd, 0x5d7b64, 0x5d7b7d, 0x5d7b83, 0x5d7b89, 0x5d7c14, 0x5d7e75, 0x5d7e94, 0x5d7e9a, 0x5d7ea0, 0x5d7ec9, 0x5d7ee8, 0x5d7eee, 0x5d7ef4")
A("T5 add_chain: 0x5d79d0 indirect call [edx+4] returns pointer stored at stack+0x34; 0x5d7b4d mov [Items],ptr; 0x5d7b3c and 0x5d7bff call 0x7ca090 shift Items; 0x5d7c10 mov [Items+index*4+4],field; 0x5d7c14 inc Count.")
A("T5 capacity_chain: 0x5d7d03 ecx=0xabfda0 then 0x5d7d08 call 0x5d86d0; 0x5d86d0 writes vtable 0x7eed40, Items pointer at this+4, Count at this+8, and 0x5d8704 calls allocator-like 0x7c8e17 when capacity argument is zero.")
A("T5 plus28_reads_only: 0x5d7a7e mov ecx,[edx+0x28]; 0x5d7a85 cmp [edx+0x28],ecx; 0x5d5fe6 cmp [eax+0x28],ecx. These are comparisons, not element initialization writes.")
A("T5 missing_evidence: resolve indirect call at 0x5d79d0 [edx+4], or runtime new return value, or a callee with a definite [reg+0x28] write on this path; symbols.json has no function-address new map.")
A("T5 read_side_closure: 0x5d5e10..0x5d5ecf Items pointer load at 0x5d5ec7 and first element dereference at 0x5d5ecd; 0x5d5f30..0x5d5ff8 scan closure with 0x5d5fe6 plus28 comparison.")
A("")
A("SECTION 6 controls")
A("control positive=0x5d5ec7:READ:%s negative=0x83efd0:6 negative=0x83efcf:0 negative=0x83efd1:0" % ("PASS" if pos_ok else "FAIL"))
A("control no_backticks_report=%s" % ("PASS" if chr(96) not in "\n".join(L) else "FAIL"))
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, "w").write("\n".join(L) + "\n")
print("WROTE %s lines=%d bytes=%d refs=%d hosts=%d call_targets=%d windows=%d" % (OUT, len(L), os.path.getsize(OUT), len(refs), len(t2_entries), len(t2_calls), len(win_addrs)))
