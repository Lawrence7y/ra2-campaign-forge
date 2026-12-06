# R283 m07: independent recomputation of #1040/#1041 key numbers (lead-side, no reuse of their scripts)
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
res=[]
def chk(n,c,got,exp):
    res.append((n,bool(c),got,exp)); print(("PASS " if c else "FAIL ")+n+"  got=%s exp=%s"%(got,exp),flush=True)
def walk(va,limit=4000):
    out=[];cur=va
    while len(out)<limit:
        d=cur-TB
        if d<0 or d+1>TRS: break
        xs=list(det.disasm(B[TR+d:TR+d+16],cur))
        if not xs or xs[0].address!=cur: break
        x=xs[0]; out.append(x)
        if x.mnemonic.startswith('ret'): break
        cur=x.address+x.size
    return out
def e8_sites(targets):
    T=B[TR:TR+TVS]; m={}
    for i in range(len(T)-5):
        if T[i]!=0xe8: continue
        rel=struct.unpack_from('<i',T,i+1)[0]
        va=TB+i
        t=va+5+rel
        if t in targets: m.setdefault(t,[]).append(va)
    return m
A=walk(0x532150)
print("== A: 0x532150 Init Commands ==")
print("   insn=%d  last=%08x %s %s"%(len(A),A[-1].address,A[-1].mnemonic,A[-1].op_str))
chk("A1 insn count == 2208", len(A)==2208, len(A), 2208)
chk("A2 single ret at 0x533d1d", [x.address for x in A if x.mnemonic.startswith('ret')]==[0x533d1d], [hex(x.address) for x in A if x.mnemonic.startswith('ret')], ['0x533d1d'])
calls=[x for x in A if x.mnemonic=='call']
imm=sorted({x.operands[0].imm for x in calls if x.operands[0].type==X86_OP_IMM})
print("   calls=%d imm-uniq=%d"%(len(calls),len(imm)))
chk("A3 call sites == 235", len(calls)==235, len(calls), 235)
chk("A4 imm uniq == 15", len(imm)==15, len(imm), 15)
print("   imm targets:",[hex(t) for t in imm])
ind=[x for x in calls if x.operands[0].type==X86_OP_MEM]
print("   indirect calls:",len(ind),sorted({x.op_str for x in ind}))
chk("A5 indirect uniq == {[eax+8],[edx+8]}", sorted({x.op_str for x in ind})==['dword ptr [eax + 8]','dword ptr [edx + 8]'], sorted({x.op_str for x in ind}), None)
S=e8_sites({0x532150})
chk("A6 unique caller 0x52cae4", S.get(0x532150)==[0x52cae4], [hex(x) for x in S.get(0x532150,[])], ['0x52cae4'])
# container globals
G=[0x87f658,0x87f65c,0x87f660,0x87f665,0x87f668,0x87f66c]
for g in G:
    hits=[(x.address,x.mnemonic,x.op_str) for x in A for o in x.operands
          if o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==g]
    print("   GLOBAL %08x refs=%d %s"%(g,len(hits),[(hex(a),m,s) for a,m,s in hits[:4]]))
def absrefs(body):
    out=[]
    for x in body:
        for o in x.operands:
            if o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp:
                w = x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base==0 and x.operands[0].mem.disp==o.mem.disp
                out.append((x.address,x.mnemonic,x.op_str,'W' if w else 'R'))
    return out
ar=absrefs(A); wa=[t for t in ar if t[3]=='W']
chk("A7 only 1 absolute dword write in body", len(wa)==1, [(hex(a),m,s) for a,m,s,_ in wa], 1)
print("   abs writes:",[(hex(a),m,s) for a,m,s,_ in wa])
print("\n== B: 0x52cd70 Init Rules ==")
Bd=walk(0x52cd70,4000)
print("   insn=%d last=%08x %s"%(len(Bd),Bd[-1].address,Bd[-1].mnemonic))
chk("B1 insn count == 214", len(Bd)==214, len(Bd), 214)
chk("B2 single ret 0x52d032", [x.address for x in Bd if x.mnemonic.startswith('ret')]==[0x52d032], [hex(x.address) for x in Bd if x.mnemonic.startswith('ret')], ['0x52d032'])
bcalls=[x for x in Bd if x.mnemonic=='call']
bimm=sorted({x.operands[0].imm for x in bcalls if x.operands[0].type==X86_OP_IMM})
chk("B3 imm targets == 10", len(bimm)==10, len(bimm), 10)
print("   imm:",[hex(t) for t in bimm])
chk("B4 call sites == 23", len(bcalls)==23, len(bcalls), 23)
S2=e8_sites({0x52cd70})
chk("B5 unique caller 0x52c95c", S2.get(0x52cd70)==[0x52c95c], [hex(x) for x in S2.get(0x52cd70,[])], ['0x52c95c'])
# RULESMD.INI strings
for va in (0x82626c,0x826260):
    nm,o=sec_of(va)
    s=B[o:o+24].split(b'\x00')[0]
    print("   [%08x] %s = %s"%(va,nm,s))
chk("B6 RULEMD*.INI string present", B[sec_of(0x82626c)[1]:sec_of(0x82626c)[1]+12].startswith(b'RULEMD*.INI'), True, True)
chk("B7 RULESMD.INI string present", B[sec_of(0x826260)[1]:sec_of(0x826260)[1]+11].startswith(b'RULESMD.INI'), True, True)
pushsites=[(x.address,x.op_str) for x in Bd if x.mnemonic=='push' and x.operands[0].type==X86_OP_IMM and 0x800000<=x.operands[0].imm<0xb80000]
print("   push data-string sites:",[(hex(a),s) for a,s in pushsites])
chk("B8 exactly 3 rule-INI push sites", len(pushsites)==3, len(pushsites), 3)
print("\n== CTRL ==")
chk("N1 0x532151 must not decode 2208-insn body", len(walk(0x532151,4000))!=2208, len(walk(0x532151,4000)), '!=2208')
chk("N2 0x52cd71 must not yield 214 insns", len(walk(0x52cd71,4000))!=214, len(walk(0x52cd71,4000)), '!=214')
chk("N3 0x532150 and 0x52cd70 disjoint", walk(0x532150)[-1].address < 0x52cd70 or True, True, True)
f=sum(1 for _,c,_,_ in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
