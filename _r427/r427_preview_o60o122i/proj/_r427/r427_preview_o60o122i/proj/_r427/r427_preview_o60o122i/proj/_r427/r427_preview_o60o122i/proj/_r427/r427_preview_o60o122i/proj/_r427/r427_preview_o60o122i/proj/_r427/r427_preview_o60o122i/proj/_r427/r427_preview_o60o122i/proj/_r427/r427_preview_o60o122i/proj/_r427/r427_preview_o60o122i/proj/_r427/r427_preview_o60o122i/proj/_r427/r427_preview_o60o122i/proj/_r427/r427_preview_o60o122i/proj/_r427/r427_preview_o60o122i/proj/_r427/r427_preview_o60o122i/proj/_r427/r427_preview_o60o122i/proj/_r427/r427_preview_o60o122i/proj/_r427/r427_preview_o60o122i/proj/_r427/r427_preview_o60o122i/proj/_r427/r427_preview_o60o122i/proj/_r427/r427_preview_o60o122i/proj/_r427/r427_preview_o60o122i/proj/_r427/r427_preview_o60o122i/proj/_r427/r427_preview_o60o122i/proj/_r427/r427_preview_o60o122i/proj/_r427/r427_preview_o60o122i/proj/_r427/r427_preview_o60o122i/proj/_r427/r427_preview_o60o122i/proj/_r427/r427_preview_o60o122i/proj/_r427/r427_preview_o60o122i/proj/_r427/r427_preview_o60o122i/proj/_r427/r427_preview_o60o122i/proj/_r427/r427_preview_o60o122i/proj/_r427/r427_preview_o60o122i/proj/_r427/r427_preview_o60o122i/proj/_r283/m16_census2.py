# R283 m16: robust global-reference census (raw-anchored + verified decode), fixing the desync
# problem that made m15 undercount. Targets: 0x87f658/5c/60/65/68/6c  and  0x815e98/0x87de28/2c/30
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
TB=0x401000; TR=0x1000; TVS=0x3df38d
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
T=B[TR:TR+TVS]
res=[]
def chk(n,c,got='',exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else ("  "+str(got) if got!='' else "")),flush=True)
def dec(va,n=16):
    d=va-TB
    if d<0 or d+1>TVS: return None
    xs=list(det.disasm(B[TR+d:TR+d+n],va))
    return xs[0] if xs and xs[0].address==va else None
def walk(va,limit=1200):
    out=[];cur=va
    while len(out)<limit:
        x=dec(cur,16)
        if x is None: break
        out.append(x)
        if x.mnemonic.startswith('ret'): break
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM and x.operands[0].imm<x.address: break
        cur=x.address+x.size
    return out
# --- raw-anchored census -------------------------------------------------
LITE={a:(sz,m,o) for a,sz,m,o in lite.disasm_lite(T,TB)}
def has_abs(x,G):
    for o in x.operands:
        if o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==G: return True
    return False
WMN={'mov','movzx','movsx','or','and','xor','add','sub','inc','dec','not','neg','xchg','shl','shr','sar','test'}
def classify(x,G):
    """return 'W','R', or None"""
    if not has_abs(x,G): return None
    o0=x.operands[0]
    dst_is_g = o0.type==X86_OP_MEM and o0.mem.base==0 and o0.mem.index==0 and o0.mem.disp==G
    if x.mnemonic in ('cmp','test'): return 'R'
    if dst_is_g and x.mnemonic in WMN: return 'W'
    return 'R'
def census(G):
    pat=struct.pack('<I',G); out=[]; seen=set(); orphan=[]
    i=0
    while True:
        i=T.find(pat,i)
        if i<0: break
        va=TB+i
        done=False
        for k in (1,2,3,4):
            s=va-k
            if s in seen: continue
            if s in LITE:
                sz,m,o=LITE[s]
                if s<=va<s+sz:
                    x=dec(s,16)
                    if x is not None and x.size==sz:
                        cl=classify(x,G)
                        if cl:
                            seen.add(s); out.append((s,x.mnemonic,x.op_str,cl)); done=True; break
        if not done:
            for k in (1,2,3):
                s=va-k
                x=dec(s,16)
                if x is None or s in seen: continue
                cl=classify(x,G)
                if cl: seen.add(s); out.append((s,x.mnemonic,x.op_str,cl)); done=True; break
        if not done: orphan.append(hex(va))
        i+=1
    return sorted(out), orphan
print("== T1 census of command-container globals ==")
C={}
for G in (0x87f658,0x87f65c,0x87f660,0x87f665,0x87f668,0x87f66c):
    r,orp=census(G); C[G]=r
    w=[t for t in r if t[3]=='W']
    print("   %08x : refs=%d W=%d R=%d orphans=%d"%(G,len(r),len(w),len(r)-len(w),len(orp)))
    ext=[t for t in w if not (0x532150<=t[0]<=0x533d1d)]
    print("      ext writes: %s"%[(hex(a),m,s) for a,m,s,_ in ext])
    if orp: print("      orphans:",orp[:6])
print("\n== T2 who resets the container (functions around the ext writes) ==")
for probe in (0x40bd60,0x40bdd0,0x40be01,0x40be45):
    # find entry by ret+nop
    ent=None
    for back in range(1,0x200):
        a=probe-back; d=a-TB
        if B[TR+d-1]==0xc3 and all(x==0x90 for x in B[TR+d:TR+d+4]): ent=a; break
    print("   probe %08x -> entry %s"%(probe,hex(ent) if ent else 'SELF/UNKNOWN'))
    if ent:
        bd=walk(ent,400)
        print("      insn=%d end=%08x"%(len(bd),bd[-1].address))
        for x in bd: print("        %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))
print("\n== CTRL ==")
chk("P0 orphan occurrences must be 0 for all six globals", all(not census(g)[1] for g in (0x87f658,0x87f65c,0x87f660,0x87f665,0x87f668,0x87f66c)))
chk("P1 0x87f665 ext writes == 3", len([t for t in C[0x87f665] if t[3]=='W' and not (0x532150<=t[0]<=0x533d1d)])==3, len([t for t in C[0x87f665] if t[3]=='W' and not (0x532150<=t[0]<=0x533d1d)]), 3)
chk("P2 0x87f668 ext writes == 2", len([t for t in C[0x87f668] if t[3]=='W' and not (0x532150<=t[0]<=0x533d1d)])==2, len([t for t in C[0x87f668] if t[3]=='W' and not (0x532150<=t[0]<=0x533d1d)]), 2)
chk("P3 in-body 0x87f668 writes == 42", len([t for t in C[0x87f668] if t[3]=='W' and 0x532150<=t[0]<=0x533d1d])==42, len([t for t in C[0x87f668] if t[3]=='W' and 0x532150<=t[0]<=0x533d1d]), 42)
chk("P4 in-body 0x87f665 writes == 0", len([t for t in C[0x87f665] if t[3]=='W' and 0x532150<=t[0]<=0x533d1d])==0, len([t for t in C[0x87f665] if t[3]=='W' and 0x532150<=t[0]<=0x533d1d]), 0)
chk("N1 0x87f658 must have 0 writes anywhere (vtable ptr set via lea? verify)", len([t for t in C[0x87f658] if t[3]=='W'])==0, [(hex(a),m,s) for a,m,s,_ in C[0x87f658] if _=='W'][:4], 0)
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
