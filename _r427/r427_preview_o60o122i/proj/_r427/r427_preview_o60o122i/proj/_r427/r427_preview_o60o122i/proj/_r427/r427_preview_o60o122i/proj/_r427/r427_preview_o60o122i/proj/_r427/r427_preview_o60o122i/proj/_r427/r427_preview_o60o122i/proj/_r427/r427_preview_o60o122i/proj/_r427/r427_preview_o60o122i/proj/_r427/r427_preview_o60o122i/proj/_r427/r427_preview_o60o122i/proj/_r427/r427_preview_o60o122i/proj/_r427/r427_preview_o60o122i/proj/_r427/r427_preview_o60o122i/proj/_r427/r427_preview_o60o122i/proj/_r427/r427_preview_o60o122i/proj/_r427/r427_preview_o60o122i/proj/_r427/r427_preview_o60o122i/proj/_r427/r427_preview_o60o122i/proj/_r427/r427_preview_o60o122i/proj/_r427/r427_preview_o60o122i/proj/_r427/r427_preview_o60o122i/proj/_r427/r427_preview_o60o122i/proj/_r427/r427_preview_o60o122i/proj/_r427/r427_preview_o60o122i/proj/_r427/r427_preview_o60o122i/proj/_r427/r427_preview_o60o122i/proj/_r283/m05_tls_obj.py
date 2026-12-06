# R283 m05: identity of the object behind 0x815e98 (initial 0x87dd88) + full-image write census
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
def rd(va,n):
    nm,o=sec_of(va); return B[o:o+n] if o is not None else None
G=0x815e98; OBJ=0x87dd88
print("== T1 [0x815e98] raw ==")
print("   bytes:",rd(G,16).hex())
print("   value:",hex(dw(G)))
print("\n== T2 object 0x87dd88 first 0x60 bytes ==")
o=rd(OBJ,0x60)
print("   ",o.hex())
for i in range(0,0x60,4):
    v=struct.unpack_from('<I',o,i)[0]
    seg=None
    for nm2,base,vsz,raw,rsz in SECS:
        if base<=v<base+vsz: seg=nm2
    print("   +0x%02x = %08x %s"%(i,v,seg or ''))
print("\n== T3 is +0x8/+0xc/+0x18 self-referential (list head) ? ==")
for off in (0x0,0x4,0x8,0xc,0x10,0x14,0x18):
    v=struct.unpack_from('<I',o,off)[0]
    print("   +0x%02x -> %08x  (self? %s, self+off? %s)"%(off,v,v==OBJ,v==OBJ+off))
print("\n== T4 whole-image write census for 0x815e98 ==")
TEXTB=B[TR:TR+TVS]
wr=[];rdo=[]
for va,sz,m,op in lite.disasm_lite(TEXTB,TB):
    if '0x815e98' not in op: continue
    d=va-TB
    xs=list(det.disasm(B[TR+d:TR+d+16],va))
    if not xs: continue
    x=xs[0]
    iss=False
    for oo in x.operands:
        if oo.type==X86_OP_MEM and oo.mem.base==0 and oo.mem.index==0 and oo.mem.disp==G: iss=True
    if not iss: continue
    w = x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==0 and x.operands[0].mem.disp==G
    (wr if w else rdo).append((x.address,x.mnemonic,x.op_str))
print("   refs=%d writes=%d reads=%d"%(len(wr)+len(rdo),len(wr),len(rdo)))
for a,m,s in wr: print("     W %08x %-8s %s"%(a,m,s))
print("   read sites (first 6):")
for a,m,s in rdo[:6]: print("     R %08x %-8s %s"%(a,m,s))
print("\n== T5 non-.text writes into 0x815e98 (imm dword in .rdata/.data) ==")
pat=struct.pack('<I',G); other=[]
for nm,base,vsz,raw,rsz in SECS:
    if nm=='.text': continue
    d=B[raw:raw+min(vsz,rsz)]
    p=0
    while True:
        i=d.find(pat,p)
        if i<0: break
        other.append((nm,base+i)); p=i+1
print("   count:",len(other),[(n,hex(v)) for n,v in other])
print("\n== CTRL ==")
chk("P1 [0x815e98]==0x87dd88 points into .data", dw(G)==0x87dd88 and sec_of(0x87dd88)[0]=='.data', (hex(dw(G)),sec_of(0x87dd88)[0]))
chk("P2 object +0x0 == self (circular list head prev)", struct.unpack_from('<I',o,0)[0]==OBJ, hex(struct.unpack_from('<I',o,0)[0]))
chk("P3 object +0x4 == self (list head next)", struct.unpack_from('<I',o,4)[0]==OBJ, hex(struct.unpack_from('<I',o,4)[0]))
chk("P4 pointer global has 0 writes in .text", len(wr)==0, len(wr))
chk("P5 refs >= 10", len(wr)+len(rdo)>=10, len(wr)+len(rdo))
chk("N1 wrong global 0x815e9c must not appear as pointer target", dw(0x815e9c)!=0x87dd88, hex(dw(0x815e9c)))
chk("N2 0x87dd88+0x8 must not equal self", struct.unpack_from('<I',o,8)[0]!=OBJ, hex(struct.unpack_from('<I',o,8)[0]))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
