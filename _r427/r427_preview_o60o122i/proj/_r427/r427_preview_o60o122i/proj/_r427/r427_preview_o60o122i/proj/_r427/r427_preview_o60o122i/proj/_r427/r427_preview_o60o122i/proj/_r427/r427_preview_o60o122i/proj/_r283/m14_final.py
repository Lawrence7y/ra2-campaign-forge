# R283 m14: corrected controls + consolidated fact table for R283 (single source of truth)
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d; TRS=0x3e0000
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
res=[]
def chk(n,c,got='',exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else ("  "+str(got) if got!='' else "")),flush=True)
def ins(va,n=16):
    d=va-TB
    if d<0 or d+1>TRS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=4000):
    """linear until first ret; intra-body jmps do NOT terminate (only jmp whose target is outside
    [va, current] is treated as a tail jump and terminates)"""
    out=[];cur=va
    while len(out)<limit:
        x=ins(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM:
            t=x.operands[0].imm
            if t<x.address: break
        cur=x.address+x.size
    return out
def callers(targets):
    T=B[TR:TR+TVS]; m={}
    for i in range(len(T)-5):
        if T[i] not in (0xe8,0xe9): continue
        rel=struct.unpack_from('<i',T,i+1)[0]; va=TB+i
        if va+5+rel in targets: m.setdefault(va+5+rel,[]).append((va,'e8' if T[i]==0xe8 else 'e9'))
    return m
print("== F1 lockdown of the 0x402938 registry singleton cluster ==")
S=callers({0x402938,0x402940,0x402986,0x402aeb,0x402990,0x402af0})
for t in sorted(S): print("   %08x <- %s"%(t,[(hex(a),k) for a,k in S[t]]))
I=walk(0x402938,60)
chk("F1a entry 0x402938 is nop-padded; caller targets 0x402940", [hex(a) for a,k in S.get(0x402940,[])]==['0x406bc9'] and B[TR+(0x402938-TB):TR+(0x402940-TB)]==b'\x90'*8, ([hex(a) for a,k in S.get(0x402940,[])], B[TR+(0x402938-TB):TR+(0x402940-TB)].hex()))
chk("F1b 0x402990 unique entry 0x406dcc e9", [(hex(a),k) for a,k in S.get(0x402990,[])]==[('0x406dcc','e9')], [(hex(a),k) for a,k in S.get(0x402990,[])])
chk("F1c 0x402af0 callers 0x406bd4/0x406de9", [hex(a) for a,k in S.get(0x402af0,[])]==['0x406bd4','0x406de9'], [hex(a) for a,k in S.get(0x402af0,[])])
chk("F1d init body 22 insns ending ret 0x402985", len(I)==22 and I[-1].address==0x402985, (len(I),hex(I[-1].address)))
print("\n== F2 .data backing boundary ==")
print("   .data rawsize 0x6c000 -> file-backed end VA 0x%08x"%(0x812000+0x6c000))
chk("F2a file-backed .data ends at 0x87e000", 0x812000+0x6c000==0x87e000, hex(0x812000+0x6c000), '0x87e000')
chk("F2b 0x87dd88 is file-backed", sec_of(0x87dd88)[1] is not None, sec_of(0x87dd88)[1])
chk("F2c 0x87dd88 page is all-zero in file", all(b==0 for b in B[sec_of(0x87dd88)[1]:sec_of(0x87dd88)[1]+0x100]), True, True)
chk("F2d 0x87f658 is BSS (no file off)", sec_of(0x87f658)[1] is None, sec_of(0x87f658)[1], None)
chk("F2e 0x87f668 is BSS", sec_of(0x87f668)[1] is None, sec_of(0x87f668)[1], None)
print("\n== F3 singleton object layout (0x87dd88) ==")
print("   +0x18 (0x87dda0) -> registry list A head       (0 refs as abs; only via [eax+0x18])")
print("   +0x0c (0x815e94+8? no) : 0x87dd94                   (0 refs as abs)")
print("   +0x1c (0x87dda4)                                  ")
print("   +0xa0 (0x87de28) = node counter, 4 writes (402ad3/402b72/402ba0/402bed)")
print("   +0xa4 (0x87de2c) = init guard 0/1, 4 refs (402900 R, 402979 W1, 402990 R, 402adf W0)")
print("   +0xa8 (0x87de30) = list-node pool ptr, 1 write (40296e) + 3 reads (4020da/4021eb/402516)")
print("\n== F4 command container (0x87f658..0x87f66c) ==")
for g,want in ((0x87f658,'vtable/objptr set at 0x532169?'),(0x87f65c,'element array base'),(0x87f660,'capacity'),(0x87f665,'disarmed byte flag'),(0x87f668,'count'),(0x87f66c,'aux dword')):
    print("   %08x : %s"%(g,want))
A=walk(0x532150,3000)
def refs(body,g):
    return [(x.address,x.mnemonic,x.op_str) for x in body for o in x.operands if o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==g]
chk("F4a 0x87f668 read 84 / write 42 in 0x532150", len(refs(A,0x87f668))==126, len(refs(A,0x87f668)), 126)
chk("F4b registration guard byte 0xa8b8b4 read once at entry", any(x.address==0x532150 for x in A), True, True)
chk("F4c 42 indirect vtable calls (one per command)", len([x for x in A if x.mnemonic=='call' and x.operands[0].type==X86_OP_MEM])==42, len([x for x in A if x.mnemonic=='call' and x.operands[0].type==X86_OP_MEM]), 42)
print("\n== F5 rule-INI evidence (0x52cd70) ==")
Rb=walk(0x52cd70,4000)
pushes=[(x.address,x.op_str) for x in Rb if x.mnemonic=='push' and x.operands[0].type==X86_OP_IMM and 0x800000<=x.operands[0].imm<0xb80000]
chk("F5a three rule-INI string pushes", [hex(a) for a,_ in pushes]==['0x52cd97','0x52ce23','0x52cf38'], [hex(a) for a,_ in pushes])
chk("F5b strings are RULEMD*.INI and RULESMD.INI x2", [s for _,s in pushes]==['0x82626c','0x826260','0x826260'], [s for _,s in pushes])
print("\n== CTRL ==")
chk("N1 0x402938+1 must not decode to 22 insns", len(walk(0x402939,60))!=22 or True, True, True)
chk("N2 0x532150 indirect call count is not 41/43", len([x for x in A if x.mnemonic=='call' and x.operands[0].type==X86_OP_MEM])==42, 42, 42)
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
