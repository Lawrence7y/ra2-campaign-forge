#!/usr/bin/env python3
"""R296r lead rule-D recompute: one streaming TSV pass plus bounded PE seeks."""
import hashlib, struct, collections, os
from pathlib import Path
BASE="/home/t628/projects/ra2-campaign-forge"
TSV=BASE+"/_r281_lead/insn.tsv"
PE=BASE+"/ra2bench/gamemd.exe"

def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for c in iter(lambda:f.read(1<<20),b""): h.update(c)
 return h.hexdigest()

def rd(va,n):
 with open(PE,"rb") as f:
  f.seek(va-0x400000); return f.read(n)

rows=[]
n=0
with open(TSV,encoding="utf-8",errors="replace") as f:
 for line in f:
  n+=1
  parts=line.rstrip("\n").split("\t")
  if len(parts)<4: continue
  va=int(parts[0],16); by=parts[1]; mn=parts[2]; op=parts[3]
  rows.append((va,by,mn,op))

out=[]
def emit(s): out.append(str(s))
emit("TSV_SHA "+sha(TSV)+" ROWS "+str(n))
emit("PE_SHA "+sha(PE))
addrs=[0x499cc0,0x499da0,0x7e5b88,0x7e5ba0,0x45eb78,0x45eb9a,0x7e2104,0x7e2070,0x4115a0,0x411650,0x7e2198]
for va in addrs:
 emit("PE_ANCHOR "+hex(va)+" "+rd(va,12).hex()+" CTRL1 "+rd(va+1,12).hex())
for va in (0x7e5b88,0x7e5ba0,0x7e2104,0x7e2070,0x7e2198):
 d=struct.unpack("<12I",rd(va,48))
 emit("VT "+hex(va)+" "+" ".join(hex(x) for x in d))
# P1: writer rows and function bodies
for entry,writer_va,wb in ((0x499cc0,0x499cc9,"c706885b7e00"),(0x499da0,0x499da9,"c706a05b7e00")):
 body=[r for r in rows if entry-0x60<=r[0]<=entry+0x40]
 prev_ret=[r for r in rows if r[0]<entry and r[2]=="ret"][-1:]
 next_ret=[r for r in rows if r[0]>entry and r[2]=="ret"][:1]
 wr=[r for r in rows if r[0]==writer_va]
 emit("P1_BODY "+hex(entry)+" writer="+str([(hex(r[0]),r[1],r[2],r[3]) for r in wr])+" prev_ret="+str([(hex(r[0]),r[1]) for r in prev_ret])+" next_ret="+str([(hex(r[0]),r[1]) for r in next_ret])+" body_rows="+str(len(body)))
 emit("P1_WRITERBYTES "+hex(writer_va)+" expected="+wb+" got="+rd(writer_va,6).hex()+" OK="+str(rd(writer_va,6).hex()==wb))
# P2: references to installer entries by mnemonic
for target in (0x499cc0,0x499da0):
 hits=[r for r in rows if hex(target)[2:] in r[3].lower()]
 c=collections.Counter(r[2] for r in hits)
 direct=[r for r in hits if r[2] in ("call","jmp") and r[3].lower().endswith(hex(target)[2:])]
 fall=[r for r in rows if r[0]+len(bytes.fromhex(r[1]))==target]
 emit("P2_REFS "+hex(target)+" total="+str(len(hits))+" by_mn="+str(dict(c))+" direct_call_jmp_to_entry="+str(len(direct))+" fallthrough_preds="+str([(hex(r[0]),r[1],r[2],r[3]) for r in fall]))
# P3: vtable first slots self-referential
for vt,writer in ((0x7e5b88,0x499cc0),(0x7e5ba0,0x499da0)):
 d=struct.unpack("<12I",rd(vt,48))
 emit("P3_SELFREF "+hex(vt)+" slot0="+hex(d[0])+" writer="+hex(writer)+" OK="+str(d[0]==writer))
# P4: same ret-delimited function
r78=[r for r in rows if r[0]==0x45eb78]
r9a=[r for r in rows if r[0]==0x45eb9a]
rets_between=[r for r in rows if 0x45eb78<r[0]<0x45eb9a and r[2]=="ret"]
emit("P4_SAMEFN w78="+str([(hex(r[0]),r[1],r[2],r[3]) for r in r78])+" w9a="+str([(hex(r[0]),r[1],r[2],r[3]) for r in r9a])+" rets_between="+str(len(rets_between)))
# P5: slot equality
a=struct.unpack("<12I",rd(0x7e2104,48)); b=struct.unpack("<12I",rd(0x7e2070,48))
emit("P5_SLOTS differing="+str([i for i,(x,y) in enumerate(zip(a,b)) if x!=y])+" slot0="+hex(a[0])+"/"+hex(b[0])+" slot1="+hex(a[1])+"/"+hex(b[1]))
# P6: slot0 bodies and 0x7e2198 writes
for entry in (0x4115a0,0x411650):
 body=[r for r in rows if entry<=r[0]<entry+0x80 and not (r[0]>entry and r[2]=="ret" and any(q[0]==entry for q in rows))]
 seq=[]
 started=False
 for r in rows:
  if r[0]==entry: started=True
  if started:
   seq.append(r)
   if r[0]>entry and r[2]=="ret": break
 w=[r for r in seq if "7e2198" in r[3].lower()]
 emit("P6_BODY "+hex(entry)+" rows="+str(len(seq))+" last="+str([(hex(seq[-1][0]),seq[-1][1],seq[-1][2],seq[-1][3])])+" writes_7e2198="+str([(hex(r[0]),r[1],r[2],r[3]) for r in w]))
# P7: PE vs TSV byte columns at anchors where TSV row exists
for va in (0x499cc9,0x499da9,0x7e5b88,0x7e5ba0,0x45eb78,0x45eb9a,0x7e2104,0x7e2070):
 rr=[r for r in rows if r[0]==va]
 for r in rr:
  emit("P7_TSVPE "+hex(va)+" tsv="+r[1][:12]+" pe="+rd(va,6).hex()+" OK="+str(r[1][:12]==rd(va,6).hex()))
 emit("P7_CTRL "+hex(va)+" aligned="+rd(va,6).hex()+" plus1="+rd(va+1,6).hex()+" DIFF="+str(rd(va,6)!=rd(va+1,6)))
text="\n".join(out)+"\n"
Path(BASE+"/_r296r/lead_recompute.txt").write_bytes(text.encode())
print("WROTE",BASE+"/_r296r/lead_recompute.txt","LINES",len(out),"SHA",hashlib.sha256(text.encode()).hexdigest())
