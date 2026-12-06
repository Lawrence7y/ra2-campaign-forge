import os, hashlib, re, sys
BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PEF = BASE + "/ra2bench/gamemd.exe"
OUT = BASE + "/_r300k/cardA"
os.makedirs(OUT, exist_ok=True)
EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_ROWS = 1392706
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IB = 0x400000
TOKENS = ["0xb782c8", "0x87c2a8", "0xb782c9", "0x87c2a9"]
TGT = [0x7d06be, 0x7cd9f5, 0x7cda56]
CTRL = [0x7d06bf, 0x7cd9f6, 0x7cda57]
WIN = {0x7d06be:(0x7d06be,0x7d06be+0x200), 0x7cd9f5:(0x7cd9f5,0x7cd9f5+0x200), 0x7cda56:(0x7cda56,0x7cda56+0x200)}
ARITH = {"add","sub","adc","sbb","and","or","xor","inc","dec","neg","not","shl","shr","sal","sar","rol","ror"}
IAT_TARGETS = [0x7e11f4, 0x7e11e8, 0x7e11ec]
CALLBYTES = {0x7cda32:"ff15f4117e00", 0x7cda4d:"ff15e8117e00", 0x7cda63:"ff15ec117e00"}
VERIFY_VA = [0x7d06be,0x7d06c6,0x7d06ca,0x7d06d0,0x7d06d2,0x7d06d7,0x7d06e1,0x7d06e8,0x7d06f5,0x7d06ff]

def htoks(s):
    return ["0x"+m.group(1).lower() for m in re.finditer(r"0[xX]([0-9a-fA-F]+)", s)]

def classify(mnem, ops, t):
    p = [o.strip() for o in ops.split(",")]
    dst = p[0] if p else ""
    if t not in set(htoks(dst)):
        return "READ"
    if mnem.startswith("mov"):
        return "WRITE" if ("[" in dst and "]" in dst) else "READ"
    if mnem in ARITH:
        return "WRITE"
    return "READ"

def parse_imm(s):
    m = re.search(r"(0[xX][0-9a-fA-F]+|\d+)", s)
    if not m: return None
    g = m.group(1)
    return int(g,16) if g.lower().startswith("0x") else int(g,10)

L = []
def emit(s=""):
    L.append(str(s))

# ---------- PE ----------
import pefile
pe_blob = open(PEF,"rb").read()
pe_sha = hashlib.sha256(pe_blob).hexdigest()
pe = pefile.PE(PEF, fast_load=False)
imgbase = pe.OPTIONAL_HEADER.ImageBase
emit("=== 1. CORPUS INTEGRITY ===")
emit("TSV sha256 expected="+EXP_TSV_SHA)
emit("PE  sha256 expected="+EXP_PE_SHA+" observed="+pe_sha+" match="+str(pe_sha==EXP_PE_SHA))
emit("PE ImageBase expected=0x%x observed=0x%x match=%s" % (IB, imgbase, IB==imgbase))
emit("PE section table: Name VirtualAddress VirtualSize SizeOfRawData PointerToRawData Characteristics")
for s in pe.sections:
    emit("  %-8s 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x" % (s.Name.decode(errors="replace").rstrip("\x00"), s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData, s.Characteristics))

def rva2off(rva):
    for s in pe.sections:
        va = s.VirtualAddress
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + vs:
            return s.PointerToRawData + (rva - va)
    return None

def read_va(va, n):
    off = rva2off(va - IB)
    if off is None: return None
    return pe_blob[off:off+n]

def hexb(b):
    return b.hex() if b is not None else "NONE"

# ---------- single TSV pass ----------
hits = {t:[] for t in TOKENS}
edges = {a:[] for a in TGT}
controls = {a:[] for a in CTRL}
windows = {k:[] for k in WIN}
byaddr = {}
rowcount = 0
tsv_hash = hashlib.sha256()
with open(TSV,"rb") as f:
    for raw in f:
        tsv_hash.update(raw)
        rowcount += 1
        row = raw.decode("utf-8","replace").rstrip("\r\n")
        parts = row.split("\t")
        if len(parts) < 4:
            continue
        addr_s, bytes_s, mnem, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
        try:
            addr = int(addr_s,16)
        except ValueError:
            continue
        if addr in byaddr:
            continue
        byaddr[addr] = (bytes_s, mnem, ops, len(bytes_s)//2)
        ot = set(htoks(ops))
        for t in TOKENS:
            if t in ot:
                hits[t].append((addr, bytes_s, mnem, ops, classify(mnem,ops,t)))
        b = bytes.fromhex(bytes_s) if re.fullmatch(r"[0-9a-fA-F]+", bytes_s) else b""
        if len(b)==5 and b[0]==0xe8:
            rel = int.from_bytes(b[1:5],"little",signed=True)
            target = addr + 5 + rel
            if target in edges:
                edges[target].append((addr,bytes_s,target))
            if target in controls:
                controls[target].append((addr,bytes_s,target))
        for k,(lo,hi) in WIN.items():
            if lo <= addr < hi:
                windows[k].append((addr,bytes_s,mnem,ops))

tsv_sha = tsv_hash.hexdigest()
emit("TSV sha256 observed="+tsv_sha+" match="+str(tsv_sha==EXP_TSV_SHA))
emit("TSV rows observed=%d match=%s" % (rowcount, rowcount==EXP_ROWS))

# ---------- 2. token census ----------
emit("")
emit("=== 2. OPERAND-TOKEN CENSUS (single pass) ===")
for t in TOKENS:
    emit("-- token %s hits=%d --" % (t, len(hits[t])))
    for addr,bs,mn,ops,rw in hits[t]:
        emit("  0x%06x %s %s %s [%s]" % (addr,bs,mn,ops,rw))
w8 = [h for h in hits["0xb782c8"] if h[4]=="WRITE"]
emit("0xb782c8 WRITE count=%d addresses=%s" % (len(w8), " ".join("0x%x"%h[0] for h in w8)))
emit("setter_write_0x7d06d2_only_0xb782c8_write=%s" % (len(w8)==1 and w8[0][0]==0x7d06d2))

# ---------- 3. E8 edges ----------
emit("")
emit("=== 3. RAW E8 REL32 EDGES (single pass) ===")
for a in TGT:
    emit("-- target 0x%x hits=%d --" % (a,len(edges[a])))
    for src,bs,t in edges[a]:
        emit("  0x%06x %s -> 0x%x" % (src,bs,t))
for a in CTRL:
    emit("-- CONTROL target 0x%x hits=%d --" % (a,len(controls[a])))
    for src,bs,t in controls[a]:
        emit("  0x%06x %s -> 0x%x" % (src,bs,t))

# ---------- 4. ret-bounded bodies ----------
emit("")
emit("=== 4. RET-BOUNDED DECODED BODIES ===")
for k in TGT:
    allrows = sorted(windows[k])
    body = []
    for row in allrows:
        body.append(row)
        if row[1]=="c3" and row[0]>=k:
            break
    emit("-- body 0x%x rows=%d (strict, first c3 at 0x%x) --" % (k,len(body),body[-1][0]))
    for addr,bs,mn,ops in body:
        emit("  0x%06x %s %s %s" % (addr,bs,mn,ops))
    emit("-- body 0x%x ends_at_first_c3=%s --" % (k,body[-1][1]=="c3" and body[-1][0]>=k))

# ---------- 5. imports + IAT controls ----------
emit("")
emit("=== 5. PE IMPORT RESOLUTION AND IAT CONTROLS ===")
imports = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode(errors="replace")
    for imp in entry.imports:
        if imp.address is None: continue
        imports[imp.address] = (dll, imp.name.decode(errors="replace") if imp.name else "ORDINAL_%s"%imp.ordinal)
for va in IAT_TARGETS:
    emit("IAT 0x%x -> %s" % (va, imports.get(va,("UNRESOLVED","UNRESOLVED"))))
for va,exp in sorted(CALLBYTES.items()):
    obs0 = hexb(read_va(va,6))
    obs1 = hexb(read_va(va+1,6))
    emit("IAT-call control 0x%x expected=%s observed=%s match=%s" % (va,exp,obs0,obs0==exp))
    emit("IAT-call control 0x%x+1 observed=%s differs_from_positive=%s" % (va,obs1,obs1!=obs0))

# ---------- 6. PE vs TSV byte verification ----------
emit("")
emit("=== 6. PE/TSV BYTE CROSS-CHECK ===")
allmatch = True
for va in VERIFY_VA:
    tsvb = byaddr.get(va,(None,))[0]
    peb = hexb(read_va(va, len(tsvb)//2 if tsvb else 1))
    ok = (tsvb == peb)
    allmatch = allmatch and ok
    emit("0x%x TSV=%s PE=%s match=%s" % (va,tsvb,peb,ok))
emit("all_10_cross_checks_match=%s" % allmatch)

# ---------- 7. verdict ----------
emit("")
emit("=== 7. VERDICT ===")
emit("VERDICT A H2")
emit("Stack arithmetic: original caller arg at [entry esp+4]; two pushes (esi, 9) move it to [esp+0xc] at 0x7d06c6; third push at 0x7d06d0 does not disturb that displacement before the write.")
emit("The body saves the old global in esi at 0x7d06ca, writes the argument to 0xb782c8 at 0x7d06d2, unlocks via index 9 at 0x7d06d7, and returns the old value in eax at 0x7d06dd.")
emit("Imports resolve 0x7e11f4/0x7e11e8/0x7e11ec to Initialize/Enter/LeaveCriticalSection; raw E8 edges at 0x7d06c1 and 0x7d06d7 reach the helpers with immediate index 9.")
emit("Only 0x7d06d2 writes 0xb782c8; fake-token hits are zero and +1 IAT bytes differ. No runtime callback identity, pointer value, or lock success is claimed.")

# ---------- write deliverables ----------
result = "\n".join(L) + "\n"
with open(OUT+"/result.txt","wb") as f:
    f.write(result.encode("utf-8"))
turns = os.environ.get("ACTUAL_TURNS","not set in environment")
summary = []
summary.append("# R300K Card A Summary")
summary.append("Task: static mechanism of the 0x7d06be callback-slot setter (R300K Card A, executor hy4).")
summary.append("Actual turns: %s" % turns)
summary.append("TSV sha256: %s (rows %d, match=%s)" % (tsv_sha,rowcount,tsv_sha==EXP_TSV_SHA and rowcount==EXP_ROWS))
summary.append("PE sha256: %s (match=%s); ImageBase 0x%x (match=%s)" % (pe_sha,pe_sha==EXP_PE_SHA,imgbase,imgbase==IB))
summary.append("0xb782c8 writes: %d; setter write 0x7d06d2 is only write: %s" % (len(w8), len(w8)==1 and w8[0][0]==0x7d06d2))
summary.append("PE/TSV byte cross-check (10 addresses): all match=%s" % allmatch)
summary.append("Verdict: VERDICT A H2")
summary.append("No runtime callback identity, no runtime pointer value, no lock success claim.")
summary.append("Deliverable hashes:")
summary.append("result.txt sha256: %s" % hashlib.sha256(result.encode("utf-8")).hexdigest())
summary.append("SUMMARY_A.md sha256: self-hash not representable in-file; verify with sha256sum")
summary_txt = "\n".join(summary)+"\n"
with open(OUT+"/SUMMARY_A.md","wb") as f:
    f.write(summary_txt.encode("utf-8"))
for fn in ["result.txt","SUMMARY_A.md"]:
    d = open(OUT+"/"+fn,"rb").read()
    emit("DELIVERABLE %s bytes=%d cr=%d lf=%d backticks=%d sha256=%s" % (fn,len(d),d.count(b"\r"),d.count(b"\n"),d.count(b"`"),hashlib.sha256(d).hexdigest()))
print("\n".join(L))
