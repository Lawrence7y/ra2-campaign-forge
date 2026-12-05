#!/usr/bin/env python3
import os, re, json, hashlib, struct, sys
BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
OUTDIR = BASE + "/_r323/cardB_t"
RESULT = OUTDIR + "/result.txt"
EXPECTED = {
    "tsv": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "pe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
VBASE_FROM = 0x477be0
VBASE_TO = 0x477c40
ROOTS = [0x477be0, 0x7c8e17]
EXPLICIT_ROOTS = [0x477be0, 0x7c8e17]
RET_RANGES = [(0x476000, 0x47a000), (0x7c8000, 0x7ca000)]
MAX_DEPTH = 3
VTBASE = {0x7e4db8, 0x7e4e78}
REF_RE = re.compile(r"(?:0x)?7e4(?:db8|e78)", re.I)
STORE_MNEMONICS = {
    "mov","movzx","movsx","movsxd","movabs","xchg","add","sub","adc","sbb","and","or","xor",
    "shl","shr","sar","rol","ror","inc","dec","neg","not","imul","mul","div","idiv","lea",
    "stos","stosb","stosw","stosd","movs","cmpxchg","xadd","bt","bts","btr","btc","bset","bclr",
}


def ah(a):
    return "%08x" % a


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def read_chunk(path, off, size):
    with open(path, "rb") as f:
        f.seek(off)
        return f.read(size)


def pe_sections(pe_path):
    hdr = read_chunk(pe_path, 0, 0x1000)
    e_lfanew = struct.unpack_from("<I", hdr, 0x3c)[0]
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", hdr, coff + 2)[0]
    optsz = struct.unpack_from("<H", hdr, coff + 16)[0]
    magic = struct.unpack_from("<H", hdr, coff + 20)[0]
    if magic == 0x20b:
        image_base = struct.unpack_from("<Q", hdr, coff + 24)[0]
    else:
        image_base = struct.unpack_from("<I", hdr, coff + 48)[0]
    sec_off = coff + 20 + optsz
    secs = []
    for i in range(nsec):
        o = sec_off + 40 * i
        name = hdr[o:o+8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", hdr, o + 8)
        secs.append((name, image_base + vaddr, vsize, rawptr, rawsize))
    return secs


def va_to_off(secs, va, size=64):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= va < vaddr + max(vsize, rawsize):
            delta = va - vaddr
            if delta + size <= rawsize:
                return rawptr + delta, name
            return rawptr + delta, name
    return None, None


def pe_anchor(pe_path, secs, va):
    off, sec = va_to_off(secs, va, 64)
    if off is None:
        return "anchor %s off=NA section=NA bytes=NA dwords=NA" % ah(va)
    b = read_chunk(pe_path, off, 64)
    if len(b) != 64:
        return "anchor %s off=NA section=NA bytes=NA dwords=NA" % ah(va)
    dws = [struct.unpack_from("<I", b, i)[0] for i in range(0, 64, 4)]
    ds = " ".join("%08x" % x for x in dws)
    return "anchor %s off=%08x section=%s bytes=%s dwords=%s" % (
        ah(va), off, sec or "NA", b.hex(), ds)


def classify_store(row):
    mn = row["mnemonic"].lower()
    ops = row["operands"].replace(" ", "")
    if mn == "push" or mn.startswith("push"):
        return "push_ref"
    if mn == "call" or mn.startswith("call") or mn in ("jmp", "ljmp"):
        return "call_jmp_ref"
    if not ops:
        return "operand_ref"
    first = ops.split(",", 1)[0]
    if "7e4db8" in first or "7e4e78" in first:
        return "store" if mn in STORE_MNEMONICS else "write_like_ref"
    if (mn in STORE_MNEMONICS and "[" in first and
            ("7e4db8" in ops or "7e4e78" in ops)):
        return "store"
    return "operand_ref"


def base_extract(ops):
    m = re.search(r"\[([^]]+)\]", ops)
    if not m:
        return "no_bracket"
    inner = m.group(1).replace(" ", "")
    parts = re.split(r"[+]", inner)
    if parts and re.fullmatch(r"(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)", parts[0], re.I):
        if len(parts) == 1:
            return parts[0].lower() + "+0x0"
        return parts[0].lower() + "+" + parts[1].lower()
    if inner.lower().startswith("esp+"):
        return "esp+" + inner[4:]
    return inner.lower()


def direct_e8_target(row):
    mn = row["mnemonic"].lower()
    if mn != "call" and not mn.startswith("call"):
        return None
    ops = row["operands"].replace(" ", "")
    if ops.startswith("0x"):
        try:
            return int(ops[2:], 16)
        except ValueError:
            return None
    m = re.fullmatch(r"([0-9a-fA-F]{6,8})", ops)
    if m:
        return int(m.group(1), 16)
    return None


rows_by_addr = {}
ret_rows = []
all_vbase_rows = []
vbase_edges = []
all_ref_va = []
all_known_addrs = set()
row_count = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 4:
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            continue
        row_count += 1
        all_known_addrs.add(a)
        row = {"addr": a, "bytes": parts[1], "mnemonic": parts[2], "operands": parts[3]}
        if any(lo <= a < hi for lo, hi in RET_RANGES) and parts[2].lower().startswith("ret"):
            ret_rows.append(row)
        if VBASE_FROM <= a <= VBASE_TO:
            all_vbase_rows.append(row)
            t = direct_e8_target(row)
            if t is not None:
                vbase_edges.append({"from": a, "to": t,
                                    "via": "vbase_e8@%08x" % a,
                                    "target_present": t in all_known_addrs})
        if REF_RE.search(parts[3]):
            all_ref_va.append(row)
        rows_by_addr[a] = row

ret_addrs = sorted(r["addr"] for r in ret_rows)
rets_by_lo = {}
for r in ret_rows:
    rets_by_lo.setdefault(r["addr"], []).append(r)


def next_ret(start):
    for ra in ret_addrs:
        if ra > start:
            return ra
    return None

nodes = []
for ve in vbase_edges:
    ve["target_present"] = ve["to"] in all_known_addrs
queue = [(va, "root", 0) for va in EXPLICIT_ROOTS]
for ve in vbase_edges:
    if ve["target_present"]:
        queue.append((ve["to"], ve["via"], 1))
seen = set()
edges = list(vbase_edges)
while queue:
    va, via, depth = queue.pop(0)
    if va in seen or depth > MAX_DEPTH or va not in rows_by_addr:
        continue
    seen.add(va)
    end = next_ret(va)
    if end is None:
        body = []
        bounded = False
    else:
        body = [rows_by_addr[a] for a in sorted(rows_by_addr) if va <= a <= end]
        bounded = True
    nodes.append({"va": va, "via": via, "depth": depth, "start": va, "end": end,
                  "bounded": bounded, "rows": body})
    for r in body:
        direct_target = direct_e8_target(r)
        if direct_target is None:
            continue
        e = {"from": r["addr"], "to": direct_target, "via": "direct_e8@%08x" % r["addr"],
             "via_node": va, "target_present": direct_target in rows_by_addr}
        edges.append(e)
        if e["target_present"] and direct_target not in seen:
            queue.append((direct_target, "direct_e8@%08x" % r["addr"], depth + 1))

def frow(r):
    return "%s %s %s %s" % (ah(r["addr"]), r["bytes"], r["mnemonic"], r["operands"])

L = []
add = L.append
add("R323T CARD B EVIDENCE - SINGLE STREAMING PASS")
add("HYPOTHESES H1 downstream direct-E8 ret body writes 0x7e4e78 to same syntactic base; H2 no such write; H3 undecidable")
add("CONTROLS")
add("INPUT row_count=%d" % row_count)
for label, path, got in (("tsv", TSV, sha(TSV)), ("pe", PE, sha(PE)), ("sym", SYM, sha(SYM))):
    add("HASH %s %s expected=%s match=%s" % (label, got, EXPECTED[label], got == EXPECTED[label]))
for a in (0x477bf8, 0x477c0e, 0x477c15, 0x7c8e17):
    add("ANCHOR_PRESENT %s %s" % (ah(a), a in rows_by_addr))
add("FAKE_CONTROL 0x477c16 present=%s expected=no" % (0x477c16 in rows_by_addr))
add("RET_ROWS count=%d first=%s last=%s" % (len(ret_rows), ah(ret_addrs[0]) if ret_addrs else "NA", ah(ret_addrs[-1]) if ret_addrs else "NA"))
add("VBASE 0x477be0..0x477c40 rows=%d" % len(all_vbase_rows))
for r in all_vbase_rows:
    add("VBASE " + frow(r))
add("ROOT 0x7c8e17 first_rows")
for r in [x for x in nodes if x["va"] == 0x7c8e17][0]["rows"][:6]:
    add("ROOT7C " + frow(r))
seen_edges = set()
uniq_edges = []
for e in edges:
    k = (e["from"], e["to"], e["via"])
    if k not in seen_edges:
        seen_edges.add(k)
        uniq_edges.append(e)
uniq_edges.sort(key=lambda e: (e["from"], e["to"], e["via"]))
edges = uniq_edges
add("DIRECT_EDGES count=%d depth_limit=%d" % (len(edges), MAX_DEPTH))
for e in edges:
    add("EDGE from=%s to=%s via=%s target_present=%s" % (ah(e["from"]), ah(e["to"]), e["via"], e["target_present"]))
add("REACHED_NODES count=%d" % len(nodes))
for n in nodes:
    add("NODE %s via=%s depth=%d start=%s end=%s bounded=%s rows=%d" % (
        ah(n["va"]), n["via"], n["depth"], ah(n["start"]), ah(n["end"] if n["end"] is not None else 0), n["bounded"], len(n["rows"])))
add("OBJECT_REF_ROWS count=%d" % len(all_ref_va))
for r in all_ref_va:
    add("REFALL " + frow(r))
add("REACHED_BODY_RESULTS")
same_base = []
any_e78_store = []
for n in nodes:
    refs = [r for r in n["rows"] if REF_RE.search(r["operands"])]
    indirect = [r for r in n["rows"] if r["mnemonic"].lower() in
                ("call", "jmp", "ljmp") and "[" in r["operands"]]
    add("BODY %s refs=%d indirect_call_jmp=%d" % (ah(n["va"]), len(refs), len(indirect)))
    for r in indirect:
        add("INDIRECT " + ah(n["va"]) + " " + frow(r))
    db8 = []
    e78 = []
    for r in refs:
        val = 0x7e4db8 if "7e4db8" in r["operands"].lower() else 0x7e4e78
        cls = classify_store(r)
        bs = base_extract(r["operands"])
        line = "REF " + ah(n["va"]) + " val=%s cls=%s base=%s %s" % (ah(val), cls, bs, frow(r))
        add(line)
        if val == 0x7e4db8 and cls == "store":
            db8.append((r, bs))
        if val == 0x7e4e78 and cls == "store":
            e78.append((r, bs))
            any_e78_store.append((n["va"], r, bs))
    for r, bs in db8:
        for r2, bs2 in e78:
            if bs == bs2:
                same_base.append((n["va"], r, r2, bs))
    add("SUMMARY_BODY %s db8_stores=%d e78_stores=%d same_base_pairs=%d" % (
        ah(n["va"]), len(db8), len(e78), sum(1 for x in same_base if x[0] == n["va"])))
add("VBASE_E8_EDGES count=%d" % len(vbase_edges))
for e in vbase_edges:
    add("VB_EDGE from=%s to=%s via=%s target_present=%s" % (
        ah(e["from"]), ah(e["to"]), e["via"], e["target_present"]))
add("GLOBAL_SAME_BASE_PAIRS count=%d" % len(same_base))
for nv, r1, r2, bs in same_base:
    add("PAIR node=%s base=%s db8=%s e78=%s" % (ah(nv), bs, frow(r1), frow(r2)))
add("GLOBAL_E78_STORES count=%d" % len(any_e78_store))
for nv, r, bs in any_e78_store:
    add("E78STORE node=%s base=%s %s" % (ah(nv), bs, frow(r)))
add("PE_ANCHORS")
secs = pe_sections(PE)
for a in (0x477bf8, 0x477c15, 0x7c8e17):
    add(pe_anchor(PE, secs, a))
for nv, r, bs in any_e78_store:
    add(pe_anchor(PE, secs, r["addr"]))
add("SYMBOLS object identity mapping only")
try:
    sd = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))
    for cls in sd.get("classes", {}).values():
        if isinstance(cls, dict) and str(cls.get("vtable_va", "")).upper() in ("007E4DB8", "007E4E78"):
            add("SYM %s vtable=%s bases=%s vfuncs=%s" % (
                cls.get("name"), cls.get("vtable_va"), cls.get("bases"), cls.get("vfuncs")))
except Exception as ex:
    add("SYM_ERROR " + str(ex))
add("VERDICT_INPUT same_base_pairs=%d e78_stores=%d reached_nodes=%d edges=%d" % (
    len(same_base), len(any_e78_store), len(nodes), len(edges)))
if same_base:
    add("VERDICT H1")
elif any_e78_store:
    add("VERDICT H3")
else:
    add("VERDICT H2")
os.makedirs(OUTDIR, exist_ok=True)
raw = "\n".join(L) + "\n"
if "\r" in raw or chr(96) in raw:
    sys.stderr.write("output contains CR or backtick; refusing write" + chr(10))
    sys.exit(2)
open(RESULT, "w", encoding="utf-8", newline="\n").write(raw)
print("wrote", RESULT, "lines", len(L), "rows", row_count, "same_base", len(same_base),
      "e78_stores", len(any_e78_store), "nodes", len(nodes), "edges", len(edges))
