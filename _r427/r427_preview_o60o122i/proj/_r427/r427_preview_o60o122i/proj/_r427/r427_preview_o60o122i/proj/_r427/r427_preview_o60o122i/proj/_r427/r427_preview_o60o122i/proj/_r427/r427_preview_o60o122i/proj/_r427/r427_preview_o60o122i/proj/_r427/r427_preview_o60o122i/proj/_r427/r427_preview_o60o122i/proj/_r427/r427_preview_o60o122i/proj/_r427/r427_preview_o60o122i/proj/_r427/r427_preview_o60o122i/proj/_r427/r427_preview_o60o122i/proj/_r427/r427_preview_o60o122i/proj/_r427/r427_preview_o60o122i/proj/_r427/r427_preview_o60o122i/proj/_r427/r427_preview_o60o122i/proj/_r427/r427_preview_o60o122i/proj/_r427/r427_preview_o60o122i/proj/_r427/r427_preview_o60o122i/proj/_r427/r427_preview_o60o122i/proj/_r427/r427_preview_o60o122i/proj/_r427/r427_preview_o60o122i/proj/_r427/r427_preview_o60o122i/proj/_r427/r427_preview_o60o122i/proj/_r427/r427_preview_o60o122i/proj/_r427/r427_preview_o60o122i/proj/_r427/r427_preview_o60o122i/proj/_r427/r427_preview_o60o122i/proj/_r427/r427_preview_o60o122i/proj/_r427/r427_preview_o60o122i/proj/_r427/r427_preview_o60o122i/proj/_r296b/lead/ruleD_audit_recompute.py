#!/usr/bin/env python3
"""R296b lead rule-D recompute of auditor #1547's B-control-flow claim.
One streaming TSV pass + bounded PE seeks; all facts emitted with PASS/FAIL."""
import hashlib, struct
from collections import deque
ROOT="/home/t628/projects/ra2-campaign-forge"
TSV=ROOT+"/_r281_lead/insn.tsv"
PE=ROOT+"/ra2bench/gamemd.exe"
EXP_TSV="3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
OUT=ROOT+"/_r296b/lead/ruleD_audit_recompute.txt"
checks=[]
def ck(n,g,e=None):
    ok=(g==e) if e is not None else bool(g)
    checks.append((n,ok,g,e)); return ok
def sha(b): return hashlib.sha256(b).hexdigest()

ped=open(PE,"rb").read(); ck("PE sha",sha(ped),EXP_PE)
peoff=struct.unpack_from("<I",ped,0x3C)[0]; nsec=struct.unpack_from("<H",ped,peoff+6)[0]
optsz=struct.unpack_from("<H",ped,peoff+20)[0]; ib=struct.unpack_from("<I",ped,peoff+24+28)[0]
ck("ImageBase",hex(ib),"0x400000")
secs=[]
for i in range(nsec):
    o=peoff+24+optsz+40*i
    vsz,va,rsz,ro=struct.unpack_from("<IIII",ped,o+8); secs.append((va,vsz,ro,rsz))
def rd16(va):
    r=va-ib
    for sva,vsz,ro,rsz in secs:
        if sva<=r<sva+max(vsz,rsz): return ped[ro+(r-sva):ro+(r-sva)+16].hex()
    return None

h=hashlib.sha256(); rows=0
branches=[]; rows_wanted={0x7cfadb,0x7cfaed,0x7cfaef,0x7cfafe,0x7cfb00,0x7cfb03}
got={}
with open(TSV,"rb") as f:
    for raw in f:
        h.update(raw); rows+=1
        p=raw.rstrip(b"\n").decode("utf-8","replace").split("\t")
        if len(p)<3: continue
        a=int(p[0],16)
        if a in rows_wanted and a not in got:
            got[a]=(p[2].lower(), p[3] if len(p)>3 else "", p[1].lower())
        m=p[2].lower()
        if m.startswith("j") and len(p)>3:
            op=p[3].strip()
            if op.startswith("0x"):
                t=int(op,16)
                if 0x7cfaa0<=t<=0x7cfb10:
                    branches.append((a,m,op))
ck("TSV sha",h.hexdigest(),EXP_TSV); ck("TSV rows",rows,1392706)

ck("0x7cfadb reload",got.get(0x7cfadb,("", "", ""))[:2],("mov","eax, dword ptr [ebp + 8]"))
ck("0x7cfb00 reload",got.get(0x7cfb00,("", "", ""))[:2],("mov","eax, dword ptr [ebp + 8]"))
ck("0x7cfaed guard",got.get(0x7cfaed,("", "", ""))[:2],("jbe","0x7cfaf2"))
ck("0x7cfaef sub",got.get(0x7cfaef,("", "", ""))[:2],("sub","eax, 0x14"))
ck("0x7cfafe jmp",got.get(0x7cfafe,("", "", ""))[:2],("jmp","0x7cfb03"))
ck("0x7cfb03 store",got.get(0x7cfb03,("", "", ""))[:2],("mov","dword ptr [0xb78b90], eax"))
ck("PE 0x7cfadb",rd16(0x7cfadb),"8b450883c40cff0d948bb7003b05908b")
ck("PE 0x7cfb00",rd16(0x7cfb00),"8b4508a3908bb7008935888bb7005f5e")
ck("PE 0x7cfafe",rd16(0x7cfafe),"eb038b4508a3908bb7008935888bb700")

into_store=[b for b in branches if b[2]=="0x7cfb03"]
sources_to_reload=[hex(b[0]) for b in branches if b[2]=="0x7cfb00"]
ck("only branch into store is 0x7cfafe",[(b[0],b[1]) for b in into_store],[(0x7cfaFE,"jmp")])
ck("branches into reload",sorted(sources_to_reload),["0x7cfa1b","0x7cfa92"])

aud=open(ROOT+"/_r296b/audit/audit_out.txt","rb").read()
ck("auditor total 205 PASS",b"TOTAL 205 PASS 205 FAIL 0" in aud,True)
ck("auditor CARD B DISAGREE",b"CARD B: DISAGREE on the H2 verdict" in aud,True)
ck("auditor CARD A AGREE",b"CARD A: AGREE" in aud,True)
for f in ["_r296b/audit/audit_out.txt","_r296b/audit/audit_r296b.py","_r296b/lead/lead_recompute.py"]:
    b=open(ROOT+"/"+f,"rb").read()
    ck("CR zero "+f,b.count(b"\r"),0)

os_makedirs=__import__("os").makedirs
os_makedirs(ROOT+"/_r296b/lead",exist_ok=True)
with open(OUT,"w") as f:
    for n,ok,g,e in checks: f.write("%s %s got=%r exp=%r\n"%("PASS" if ok else "FAIL",n,g,e))
    np=sum(1 for _,ok,_,_ in checks if ok)
    f.write("TOTAL %d PASS %d FAIL %d\n"%(len(checks),np,len(checks)-np))
print("PASS=%d/%d output=%s"%(sum(1 for _,ok,_,_ in checks if ok),len(checks),OUT))
