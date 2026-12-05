#!/usr/bin/env python3
import hashlib, os, re, bisect
BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
NEG = os.environ.get("R330_NEG", "0") == "1"
res = []
def chk(name, ok, detail=""):
    res.append((name, bool(ok), detail))
    print(("PASS" if ok else "FAIL"), name, detail)
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""): h.update(c)
    return h.hexdigest()
rows = []; parses = 0
for line in open(TSV, "r", encoding="utf-8", errors="replace", newline=""):
    p = line.rstrip("\n").split("\t")
    if len(p) != 4: parses += 1; continue
    try: rows.append((int(p[0], 16), p[1], p[2], p[3]))
    except ValueError: parses += 1
by = {r[0]: r for r in rows}
idx = {r[0]: i for i, r in enumerate(rows)}
rets = [i for i, r in enumerate(rows) if r[2].lower() == "ret"]
def ret_bounds(addr):
    i = idx[addr]
    l = bisect.bisect_right(rets, i) - 1
    r = bisect.bisect_left(rets, i)
    return rows[rets[l]][0], rows[rets[r]][0]
def body(addr):
    l, r = ret_bounds(addr)
    rr = [x for x in rows if l < x[0] < r]
    return rr[0][0], rr[-1][0], len(rr)
chk("corpus hash", sha(TSV) == EXP_TSV and not NEG, sha(TSV))
chk("PE hash", sha(PE) == EXP_PE, sha(PE))
chk("row count", len(rows) == 1392706, str(len(rows)))
chk("parse failures", parses == 0, str(parses))
exact = {
 0x7d488d:("397e50","cmp","dword ptr [esi + 0x50], edi"),
 0x7d48a0:("894650","mov","dword ptr [esi + 0x50], eax"),
 0x7d48de:("8b0da4cb8700","mov","ecx, dword ptr [0x87cba4]"),
 0x7d48f0:("3bc1","cmp","eax, ecx"),
 0x7d4a73:("8bf0","mov","esi, eax"),
 0x7d4aa4:("8b7508","mov","esi, dword ptr [ebp + 8]"),
 0x7d4b26:("8b5650","mov","edx, dword ptr [esi + 0x50]"),
 0x7d58fb:("8bf0","mov","esi, eax"),
 0x7d596b:("8b7e50","mov","edi, dword ptr [esi + 0x50]"),
}
for a,(b,m,o) in exact.items():
    r = by.get(a)
    chk("exact %x" % a, bool(r and r[1]==b and r[2]==m and r[3]==o),
        "%s %s %s" % (r[1],r[2],r[3]) if r else "absent")
fakes = (0x7d4a74,0x7d4aa5,0x7d4b27,0x7d58fc,0x7d596c,0x7d488e,0x7d48a1,0x7d48df,0x7d48f1)
for a in fakes: chk("fake %x absent" % a, a not in by)
# A1 auditor verdict
chk("A1 family1 ret bounds", ret_bounds(0x7d4b26)==(0x7d4a0d,0x7d4b91), "%x %x" % ret_bounds(0x7d4b26))
chk("A1 family2 ret bounds", ret_bounds(0x7d596b)==(0x7d58ef,0x7d5a2d), "%x %x" % ret_bounds(0x7d596b))
chk("A1 body1", body(0x7d4b26)==(0x7d4a10,0x7d4b90,137), str(body(0x7d4b26)))
chk("A1 body2", body(0x7d596b)==(0x7d58f0,0x7d5a2c,101), str(body(0x7d596b)))
chk("A1 executor body endpoints differ", (0x7d4b8e,0x7d5a2a)!=(0x7d4b90,0x7d5a2c))
# A2 two esi defs in family1, both before 0x7d4b26
l,r = ret_bounds(0x7d4b26)
defs1 = [x for x in rows if l<x[0]<0x7d4b26 and re.match(r"esi\s*,", x[3]) and x[2].lower() in ("mov","lea","pop","xor","add","sub","and","or")]
chk("A2 family1 esi defs", [(hex(x[0]),x[1]) for x in defs1]==[("0x7d4a73","8bf0"),("0x7d4aa4","8b7508")], str([(hex(x[0]),x[1]) for x in defs1]))
chk("A2 last def family1", defs1[-1][0]==0x7d4aa4)
# A3 family2 single esi def
l2,r2 = ret_bounds(0x7d596b)
defs2 = [x for x in rows if l2<x[0]<0x7d596b and re.match(r"esi\s*,", x[3]) and x[2].lower() in ("mov","lea","pop","xor","add","sub","and","or")]
chk("A3 family2 esi defs", [(hex(x[0]),x[1]) for x in defs2]==[("0x7d58fb","8bf0")], str([(hex(x[0]),x[1]) for x in defs2]))
# A4 byte prefixes match PE raw windows
import struct
pe = open(PE,"rb").read()
def pe_raw(va,n=32):
    rva = va-0x400000
    return pe[rva:rva+n]
for a in (0x7d4a73,0x7d4aa4,0x7d4b26,0x7d58fb,0x7d596b,0x7d488d,0x7d48a0,0x7d48de,0x7d48f0):
    chk("PE prefix %x" % a, pe_raw(a).hex().startswith(by[a][1]))
# B1 same owner
chk("B1 store owner", ret_bounds(0x7d48a0)==(0x7d482b,0x7d4974), "%x %x" % ret_bounds(0x7d48a0))
chk("B1 reader owner", ret_bounds(0x7d48de)==(0x7d482b,0x7d4974), "%x %x" % ret_bounds(0x7d48de))
chk("B1 same", ret_bounds(0x7d48a0)==ret_bounds(0x7d48de))
# B2 wildcard claim is not a literal byte match
chk("B2 actual 0x7d48f0 bytes", by[0x7d48f0][1]=="3bc1", by[0x7d48f0][1])
chk("B2 wildcard not literal", not re.fullmatch("83f8[0-9a-fA-F]{2}", by[0x7d48f0][1]))
# B3 only store in band
band = [x for x in rows if 0x7d4800<=x[0]<=0x7d5a70 and re.search(r"dword ptr \[[a-z]{3} \+ 0x50\]", x[3])]
stores = [x for x in band if x[2].lower() in ("mov","and","or","add","sub","xor") and x[3].split(",",1)[0].endswith("+ 0x50]")]
chk("B3 band rows", len(band)==8, str(len(band)))
chk("B3 store count", len(stores)==1 and stores[0][0]==0x7d48a0, str([(hex(x[0]),x[1]) for x in stores]))
# B4 flows
flows=[]
for x in rows:
    m = re.match(r"0x([0-9a-f]+)$", x[3].strip())
    if x[2].lower() in ("call","jmp") and m:
        t = int(m.group(1),16)
        if 0x7d482b<=t<=0x7d4974: flows.append((x[0],t,x[1],x[2]))
chk("B4 flow rows", [(hex(a),hex(t),b,m) for a,t,b,m in flows]==[("0x7d48f8","0x7d48cf","ebd5","jmp"),("0x7d49ac","0x7d4970","ebc2","jmp")], str([(hex(a),hex(t)) for a,t,_,_ in flows]))
# C1 hygiene
files = ["_r330/cardA/evidence.py","_r330/cardA/result.txt","_r330/cardA/SUMMARY_A.md",
         "_r330/cardB/evidence.py","_r330/cardB/result.txt","_r330/cardB/SUMMARY_B.md",
         "_r330/audit/evidence.py","_r330/audit/result.txt","_r330/audit/AUDIT.md"]
for rel in files:
    d = open(BASE+"/"+rel,"rb").read()
    chk("hygiene "+rel, b"\r" not in d and b"`" not in d, "bytes=%d cr=%d bt=%d sha=%s" % (len(d),d.count(b"\r"),d.count(b"`"),hashlib.sha256(d).hexdigest()))
# executor verdicts
a_sum = open(BASE+"/_r330/cardA/SUMMARY_A.md",encoding="utf-8").read()
b_sum = open(BASE+"/_r330/cardB/SUMMARY_B.md",encoding="utf-8").read()
aud = open(BASE+"/_r330/audit/AUDIT.md",encoding="utf-8").read()
chk("A verdict H2", "H2 is the supported hypothesis" in a_sum)
chk("B verdict H1", "H1 is supported" in b_sum)
chk("audit tally", "AGREE=6 DISAGREE=3 UNSUPPORTED=0" in aud)
chk("audit A1 DISAGREE", re.search(r"\|\s*A1\s*\|\s*DISAGREE\s*\|",aud) is not None)
chk("audit B2 DISAGREE", re.search(r"\|\s*B2\s*\|\s*DISAGREE\s*\|",aud) is not None)
chk("audit B4 DISAGREE", re.search(r"\|\s*B4\s*\|\s*DISAGREE\s*\|",aud) is not None)
ok = sum(1 for _,v,_ in res if v)
print("TOTAL", ok, "/", len(res))
print("VERDICT", "PASS" if ok==len(res) else "FAIL")
