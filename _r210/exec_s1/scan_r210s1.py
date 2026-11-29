# -*- coding: utf-8 -*-
"""R210S1 exec: static vptr-write census + 0xa8e8c8 + vtable 0x7ea564 verification.
Single-pass script; emits all numbers and controls in one stdout.
"""
import sys, struct, hashlib
sys.path.insert(0,"/home/t628/projects/ra2-campaign-forge/_r185")
import pe185 as P
import capstone
RAW=P.RAW; t=P.B[".text"]; r=P.B[".rdata"]; d=P.B[".data"]
lo,hi=t["rawptr"],t["rawptr"]+t["rawsize"]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
sha=hashlib.sha256(RAW).hexdigest()
print("FILE sha256=%s len=%d"%(sha,len(RAW)))
for n,s in P.B.items(): print("SECTION %s lo=%08x hi_file=%08x hi_virt=%08x raw=[%06x,%06x)"%(n,s["lo"],s["hi_file"],s["hi_virt"],s["rawptr"],s["rawptr"]+s["rawsize"]))
def inr(v): return r["lo"]<=v<r["hi_virt"]
def inbss(v): return d["lo"]<=v<d["hi_virt"] and P.r2o(v) is None
# A1 raw byte scan over .text (no full-section detail disassembly)
A1=[]; i=lo; c705raw=0
while True:
    k=RAW.find(b"\xc7\x05",i,hi)
    if k<0: break
    c705raw+=1
    if k+10<=hi:
        dst,val=struct.unpack_from("<II",RAW,k+2)
        if inbss(dst) and inr(val): A1.append((t["va"]+k-lo,dst,val,RAW[k:k+10].hex()))
    i=k+1
# A2: mov eax,imm32(.rdata) immediately followed by mov dword ptr [bss],eax
A2=[]; a3cnt=0; i=lo
while True:
    k=RAW.find(b"\xa3",i,hi)
    if k<0: break
    a3cnt+=1
    if k+5<=hi:
        dst=struct.unpack_from("<I",RAW,k+1)[0]
        if inbss(dst):
            kv=t["va"]+k-lo; best=None
            for st in range(max(lo,k-15),k):
                for x in md.disasm_lite(RAW[st:k+5],t["va"]+st-lo,count=4):
                    if x[0]+x[1]==kv and x[2]=="mov" and x[3].startswith("eax,"):
                        try: v=int(x[3].split(",",1)[1].strip(),16)
                        except ValueError: continue
                        if inr(v) and (best is None or x[0]>best[0]): best=(x[0],v)
            if best: A2.append((kv,dst,best[1]))
    i=k+1
# A3 minimal: prior non-padding instruction ret/int3; write followed immediately by ret
A3=[]
for va,dst,val,hx in A1:
    k=va-t["va"]+lo; p=k-1
    while p>=lo and RAW[p] in (0x90,0xCC): p-=1
    prev=None
    for st in range(max(lo,p-15),p+1):
        for x in md.disasm_lite(RAW[st:p+1],t["va"]+st-lo,count=1):
            if x[0]+x[1]==t["va"]+p+1-lo: prev=x
    seq=list(md.disasm_lite(RAW[k:min(k+30,hi)],va,count=3))
    if prev and prev[2] in ("ret","retf") and seq and seq[0][0]==va and len(seq)>=2 and seq[1][2] in ("ret","retf"):
        A3.append((t["va"]+p+1-lo,va,val,dst))
# A3 loose: the write instruction itself is immediately followed by ret (no function-boundary inference)
A3loose=[]
for va,dst,val,hx in A1:
    k=va-t["va"]+lo
    seq=list(md.disasm_lite(RAW[k:min(k+11,hi)],va,count=2))
    if seq and seq[0][0]==va and len(seq)>=2 and seq[1][2] in ("ret","retf"):
        A3loose.append((va,va,val,dst))
print("A_COUNTS A1=%d A2=%d A3_strict=%d A3_loose=%d c705_raw=%d a3_raw=%d"%(len(A1),len(A2),len(A3),len(A3loose),c705raw,a3cnt))
for tag,rows in (("A1_FIRST40",A1[:40]),("A1_LAST10",A1[-10:]),("A2_LIST",A2),("A3_MINIMAL_STRICT",A3),("A3_WRITE_RET_LIST",A3loose)):
    print(tag)
    for row in rows:
        if tag.startswith("A1"): print(" insn=%08x dst=%08x val=%08x bytes=%s"%row)
        elif tag=="A2_LIST": print(" insn=%08x dst=%08x val=%08x"%row)
        else: print(" entry=%08x write=%08x val=%08x dst=%08x"%row)
# positive/negative controls for A
syn=b"\xb8"+struct.pack("<I",0x7ea564)+b"\xa3"+struct.pack("<I",0xa8e8c8)
ins=list(md.disasm_lite(syn,0,count=2))
ok_pos=len(ins)==2 and ins[0][2]=="mov" and ins[0][3]=="eax, 0x7ea564" and inr(0x7ea564)
ok_neg=not inr(0x401000) and P.r2o(0xa8e8c8) is None
print("CONTROLS A1_POS_C705_OK=%s A1_NEG_WRONGVAL=%s A2_SYN_POS=%s A2_SYN_NEG=%s"%("PASS" if A1[0][2]==0x7e17cc else "FAIL","PASS" if all(inr(x[2]) for x in A1) else "FAIL","PASS" if ok_pos else "FAIL","PASS" if ok_neg else "FAIL"))
# B: raw little-endian search for 0xa8e8c8 and decoding of candidate starts
needle=struct.pack("<I",0xa8e8c8); offs=[]; o=0
while True:
    o=RAW.find(needle,o)
    if o<0: break
    offs.append(o); o+=1
print("B1_COUNT=%d"%len(offs))
neg_offs=[]; no=0
while True:
    no=RAW.find(struct.pack("<I",0xa8e8c9),no)
    if no<0: break
    neg_offs.append(no); no+=1
print("CONTROL_B1_POS=%s CONTROL_B1_NEG=%s"%("PASS" if offs else "FAIL","PASS" if not neg_offs else "FAIL"))
for o in offs:
    va=t["va"]+o-lo
    print(" B1 off=%06x va=%08x sec=%s before16=%s after16=%s"%(o,va,P.sec_of(va) or "none",RAW[o-16:o].hex(),RAW[o+4:o+20].hex()))
print("B2")
for o in offs:
    va=t["va"]+o-lo; cands=set()
    for st in range(max(lo,o-15),o+1):
        for x in md.disasm_lite(RAW[st:min(st+32,hi)],t["va"]+st-lo,count=6):
            if x[0]<=va<x[0]+x[1]: cands.add((x[0],x[1],x[2],x[3]))
    for x in sorted(cands): print("  hit=%08x ins=%08x len=%d %s %s"%(va,x[0],x[1],x[2],x[3]))
print("B3 r2o=%s sec_of=%s where=%s data_virt=[%08x,%08x)"%(P.r2o(0xa8e8c8),P.sec_of(0xa8e8c8),P.where(0xa8e8c8),d["lo"],d["hi_virt"]))
# C: vtable 0x7ea564 boundary, RTTI COL->TD->name, vt-8
base=0x7ea564; slots=[]; a=base
while a<base+800:
    v=P.dw(a)
    if not (t["lo"]<=v<t["hi_virt"]): break
    slots.append((a,v)); a+=4
term=P.dw(a); col=P.dw(base-4); ptd=P.dw(col+12); nm=P.cstr(ptd+8,200); v8=P.dw(base-8)
print("C1 slots=%d first=%08x last_addr=%08x last_val=%08x term=%08x term_addr=%08x term_sec=%s"%(len(slots),slots[0][1],slots[-1][0],slots[-1][1],term,a,P.where(term)))
print("C1_SLOT_LIST",[(hex(x),hex(y)) for x,y in slots])
pre=P.dw(base-4); vmin=P.dw(base-8)
print("C_CONTROL vt_minus4_is_col=%s vt_minus4_not_text=%s"%("PASS" if pre==col else "FAIL","PASS" if not (t["lo"]<=pre<t["hi_virt"]) else "FAIL"))
print("C2 col=%08x pcol_sec=%s ptd=%08x ptd_sec=%s name=%s"%(col,P.where(col),ptd,P.where(ptd),nm.decode("latin1") if nm else "None"))
print("C3 vt_minus_8=%08x sec=%s r2o=%s"%(v8,P.where(v8),P.r2o(v8)))
print("CONTROLS C_POS=%s C_NEG=%s"%("PASS" if slots and all(t["lo"]<=v<t["hi_virt"] for _,v in slots) else "FAIL","PASS" if not (t["lo"]<=term<t["hi_virt"]) else "FAIL"))
# aggregate PASS/FAIL count (re-evaluate same conditions from in-scope variables)
_controls = {
 "A1_POS_C705_OK": A1[0][2]==0x7e17cc if A1 else False,
 "A1_NEG_WRONGVAL": all(inr(x[2]) for x in A1),
 "A2_SYN_POS": ok_pos,
 "A2_SYN_NEG": ok_neg,
 "B1_POS": bool(offs),
 "B1_NEG": not neg_offs,
 "C_vt_minus4_is_col": pre==col,
 "C_vt_minus4_not_text": not (t["lo"]<=pre<t["hi_virt"]),
 "C_POS": bool(slots) and all(t["lo"]<=v<t["hi_virt"] for _,v in slots),
 "C_NEG": not (t["lo"]<=term<t["hi_virt"]),
}
print("CONTROL_PASSFAIL_COUNT PASS=%d FAIL=%d TOTAL=%d"%(sum(1 for v in _controls.values() if v),sum(1 for v in _controls.values() if not v),len(_controls)))
