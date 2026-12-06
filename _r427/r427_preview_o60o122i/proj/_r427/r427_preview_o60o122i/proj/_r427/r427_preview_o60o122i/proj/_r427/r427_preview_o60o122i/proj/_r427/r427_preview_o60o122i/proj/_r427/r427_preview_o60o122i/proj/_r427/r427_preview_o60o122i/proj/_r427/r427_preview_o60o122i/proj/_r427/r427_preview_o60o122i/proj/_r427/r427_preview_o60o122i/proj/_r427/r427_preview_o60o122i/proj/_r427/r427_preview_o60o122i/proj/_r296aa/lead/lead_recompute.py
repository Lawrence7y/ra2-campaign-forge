#!/usr/bin/env python3
"""Lead rule-D recomputation for R296AA. One pass, all claims, positive and negative controls."""
import hashlib, re, struct, collections, sys
import pefile
TSV="_r281_lead/insn.tsv"; PE="ra2bench/gamemd.exe"
ETSV="3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EPE="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
FILES=["_r296aa/cardA/result.txt","_r296aa/cardA/SUMMARY_A.md","_r296aa/cardB/result.txt","_r296aa/cardB/SUMMARY_B.md"]
HEX=re.compile(r"0x[0-9a-fA-F]+$")
TOKS=[0x499cc0,0x499da0,0x7e5b88,0x7e5ba0,0x499cc1,0x499da1,0x7e5b89,0x7e5ba1]
res=[]
def ck(n,ok,d=""):
 res.append((n,bool(ok))); print("CHECK %s %s %s"%("PASS" if ok else "FAIL",n,d))
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b""): h.update(c)
 return h.hexdigest()
for f in FILES:
 b=open(f,'rb').read(); ck("hyg:"+f,b"\r" not in b and b"`" not in b,"bytes=%d sha=%s"%(len(b),hashlib.sha256(b).hexdigest()))
ck("tsv_sha",sha(TSV)==ETSV,sha(TSV)); ck("pe_sha",sha(PE)==EPE,sha(PE))
pe=pefile.PE(PE); ib=pe.OPTIONAL_HEADER.ImageBase; ck("imagebase",ib==0x400000,hex(ib))
def va2off(va,n=4):
 rva=va-ib
 for s in pe.sections:
  d=rva-s.VirtualAddress
  if 0<=d and d+n<=s.SizeOfRawData: return s.PointerToRawData+d,s.Name.decode().rstrip('\0')
 return None,None
for va,ev in ((0x7e5b88,0x499cc0),(0x7e5ba0,0x499da0)):
 o,s=va2off(va); dv=struct.unpack_from('<I',open(PE,'rb').read(),o)[0]
 ck("slot:%x"%va,dv==ev and s==".rdata","off=%x sec=%s val=%x"%(o,s,dv))
# single pass: rows, exact tokens, c706 writers, direct calls, rets
rows=[]; tok=collections.Counter(); c706=collections.Counter(); calls=[]; rets=[]
def exact(ops,t):
 return any(m.group(0).lower()=="0x%x"%t for m in re.finditer(r"0x[0-9a-fA-F]+",ops))
with open(TSV) as f:
 for ln,line in enumerate(f,1):
  a=line.rstrip('\n').split('\t')
  if len(a)<4: continue
  addr=int(a[0],16); by=a[1]; mn=a[2]; ops=a[3]
  rows.append((addr,by,mn,ops))
  for t in TOKS:
   if exact(ops,t): tok[t]+=1
  if by.startswith("c706") and ops=="dword ptr [esi], 0x7e5b88": c706[0x7e5b88]+=1
  if by.startswith("c706") and ops=="dword ptr [esi], 0x7e5ba0": c706[0x7e5ba0]+=1
  if mn=="call":
   m=HEX.search(ops)
   if m: calls.append(int(m.group(0),16))
  if mn=="ret": rets.append(addr)
ck("rows",len(rows)==1392706,str(len(rows)))
for t in TOKS: ck("tok:%x"%t,tok[t]==(58 if t==0x7e5b88 else 52 if t==0x7e5ba0 else 0),str(tok[t]))
ck("c706A",c706[0x7e5b88]==58,str(c706[0x7e5b88])); ck("c706B",c706[0x7e5ba0]==52,str(c706[0x7e5ba0]))
# ret-bounded bodies containing the two installer entries
rets_s=sorted(rets)
import bisect
def body(addr):
 i=bisect.bisect_left(rets_s,addr)
 st=0 if i==0 else rets_s[i-1]+1
 en=rets_s[i]
 return st,en
callset=set(calls)
for ent,slot in ((0x499cc0,0x7e5b88),(0x499da0,0x7e5ba0)):
 st,en=body(ent)
 bodyrows=[r for r in rows if st<=r[0]<=en]
 w=[r for r in bodyrows if r[1].startswith("c706")]
 print("INSTALLER_BODY entry=%x start=%x end=%x rows=%d"%(ent,st,en,len(bodyrows)))
 for r in bodyrows: print("  %x\t%s\t%s\t%s"%r)
 ck("body_selfwrite:%x"%ent,any(r[3]=="dword ptr [esi], 0x%x"%slot for r in w),"slot=%x writes=%d"%(slot,len(w)))
 ck("body_start_indirect:%x"%ent,st not in callset,"start=%x in direct-call set=%s"%(st,st in callset))
 ck("entry_indirect:%x"%ent,ent not in callset,"entry=%x in direct-call set=%s"%(ent,ent in callset))
# family body-start reachability
def fam_bodies(imm):
 out=set()
 for addr,by,mn,ops in rows:
  if by.startswith("c706") and ops=="dword ptr [esi], 0x%x"%imm: out.add(body(addr)[0])
 return out
A=fam_bodies(0x7e5b88); B=fam_bodies(0x7e5ba0)
ck("famA_count",len(A)==58,str(len(A))); ck("famB_count",len(B)==52,str(len(B))); ck("fam_disjoint",not A&B,str(len(A&B)))
ck("famA_start_called",len(A&callset)==0,str(len(A&callset)))
ck("famB_start_called",len(B&callset)==0,str(len(B&callset)))
# installer entries are interior points of the writer bodies
ck("entries_inside_bodies",all((e>=s and e<=en) for e,s,en in [(0x499cc0,*body(0x499cc0)),(0x499da0,*body(0x499da0))]),"")
# direct calls naming ANY address inside A/B bodies
def entered(fs):
 return sum(1 for s in fs if any(s<=c<=max(r[0] for r in rows if body(r[0])[0]==s) for c in callset))
print("PASS_COUNT",sum(1 for _,o in res if o),"TOTAL",len(res))
print("RESULT_TXT_SHA",sha("_r296aa/cardA/result.txt"),sha("_r296aa/cardB/result.txt"))
