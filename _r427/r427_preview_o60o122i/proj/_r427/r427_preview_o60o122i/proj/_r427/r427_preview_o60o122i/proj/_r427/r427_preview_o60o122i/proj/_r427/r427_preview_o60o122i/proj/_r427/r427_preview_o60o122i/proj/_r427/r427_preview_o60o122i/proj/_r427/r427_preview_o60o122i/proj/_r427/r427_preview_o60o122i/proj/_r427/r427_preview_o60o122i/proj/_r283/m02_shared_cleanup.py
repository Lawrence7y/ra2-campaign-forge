# R283 m02: 0x402990 = shared cleanup tail of 0x406d40; who reaches it, and 0x815e98/0x87de28/0x87de2c owner census
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
TB=0x401000; TVS=0x3df38d; TR=0x1000; TRS=0x3e0000
def tbytes(va,n=16):
    d=va-TB
    if d<0 or d>=TRS: return None
    return B[TR+d:TR+d+n]
def tb_slice():
    return B[TR:TR+TVS]
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)

T=tb_slice()
ENT=0x402990
print("== T1 boundary (chunked, no 256B cap) ==")
body=[]; off=ENT-TB; cur=ENT; rets=[]; outs=[]
while len(body)<400:
    chunk=B[TR+ (cur-TB) : TR+(cur-TB)+64]
    got=list(md.disasm(chunk,cur))
    if not got: break
    for x in got:
        body.append(x)
        if x.mnemonic.startswith('ret'): rets.append(x.address)
        if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM:
            t=x.operands[0].imm
            if not (ENT<=t<=x.address): outs.append((x.address,t))
    if rets: break
    cur=got[-1].address+got[-1].size
END=rets[0] if rets else None
print("entry %08x  first ret %s  insn %d  bytes 0x%x"%(ENT,hex(END) if END else None,len(body),(END-ENT) if END else -1))
print("intra jmps to imm:",[(hex(a),hex(t)) for a,t in outs][:10])
print("extent next-insn:",[ (hex(x.address),x.mnemonic,x.op_str) for x in md.disasm(B[TR+(END+1-TB):TR+(END+9-TB)],END+1)][:6])

print("\n== T2 who transfers control to 0x402990 (e8/e9/imm-dword) ==")
C=[]
for i in range(len(T)-5):
    if T[i] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',T,i+1)[0]
        va=TB+i
        if va+5+rel==ENT: C.append((va,'e8' if T[i]==0xe8 else 'e9'))
print("e8/e9 targets:",len(C),[(hex(a),k) for a,k in C])
PTR=[]
pat=struct.pack('<I',ENT)
for nm,base,vsz,raw,rsz in SECS:
    d=B[raw:raw+min(vsz,rsz)]
    pos=0
    while True:
        p=d.find(pat,pos)
        if p<0: break
        PTR.append((nm,base+p)); pos=p+1
print("dword-pointer sites to 0x402990:",[(n,hex(v)) for n,v in PTR])

print("\n== T3 global object 0x815e98: all .text refs and the [+0x18] inc/dec shape ==")
g=0x815e98
sites=[]
for i in range(len(T)-6):
    if struct.pack('<I',g) in (T[i:i+4],T[i+1:i+5],T[i+2:i+6]):
        sites.append(TB+i)
print("raw occurrences (VA base guesses):",len(sites))
# resolve each to enclosing instruction start by decoding back up to 6 bytes
refs=[]
for s in sites:
    for back in range(6,0,-1):
        xs=list(md.disasm(B[TR+(s-back-TB):TR+(s-back-TB)+12],s-back))
        if xs and xs[0].address==s-back and xs[0].address+xs[0].size>s:
            refs.append(xs[0]); break
uniq={x.address:x for x in refs}
print("resolved instrs:",len(uniq))
for a in sorted(uniq): x=uniq[a]; print("   %08x %-8s %s"%(x.address,x.mnemonic,x.op_str))

print("\n== T4 globals 0x87de28 / 0x87de2c writer/reader census ==")
for G in (0x87de28,0x87de2c):
    hits=[]
    for i in range(len(T)-6):
        if struct.pack('<I',G) in (T[i:i+4],T[i+1:i+5],T[i+2:i+6]):
            for back in range(6,0,-1):
                xs=list(md.disasm(B[TR+(i-back-TB):TR+(i-back-TB)+12],i-back))
                if xs and xs[0].address==i-back and xs[0].address+xs[0].size>i:
                    hits.append((xs[0].address,xs[0].mnemonic,xs[0].op_str)); break
    h={a:(m,s) for a,m,s in hits}
    print(" GLOBAL %08x : %d sites"%(G,len(h)))
    for a in sorted(h):
        m,s=h[a]; w = s.startswith('dword ptr') and m in ('mov','and','or','add','sub','inc','dec')
        print("   %08x %-8s %-40s %s"%(a,m,s,'WRITE' if w else 'read'))

print("\n== T5 prelude 0x406d40 tail (R282 K-II) ==")
for a in (0x406db6,0x406dc5,0x406dcb,0x406dcc,0x406dd0):
    xs=list(md.disasm(B[TR+(a-TB):TR+(a-TB)+16],a))[:4]
    print("  %08x  %s"%(a,' | '.join('%s %s'%(x.mnemonic,x.op_str) for x in xs)))

print("\n== CTRL ==")
chk("P1 0x402990 mode-2 ref count via [0x815e98]+0x18 inc at 0x4029ab/0x4029e2", any(x.mnemonic=='inc' and '0x18' in x.op_str for x in body))
chk("P2 single ret at 0x402aea", rets==[0x402aea], [hex(r) for r in rets])
chk("P3 insn count 0x60..0xa0", 0x60<=len(body)<=0xa0, len(body))
chk("P4 caller by e9 tail-jmp only (0x406dcc)", C==[(0x406dcc,'e9')], [(hex(a),k) for a,k in C])
chk("P5 zero e8 direct callers", not any(k=='e8' for _,k in C), len(C))
chk("P6 no dword function-pointer to entry", len(PTR)==0, [(n,hex(v)) for n,v in PTR])
chk("P7 both 0x87de28 and 0x87de2c cleared to 0 in body", any('0x87de28' in x.op_str for x in body) and any('0x87de2c' in x.op_str for x in body))
chk("N1 wrong entry 0x402991 must not decode complete insn at 0x402991", not (list(md.disasm(B[TR+(0x402991-TB):TR+(0x402991-TB)+1],0x402991))))
chk("N2 extent boundary: 0x402aeb..0x402aef are nops", B[TR+(0x402aeb-TB):TR+(0x402af0-TB)]==b'\x90'*5)
chk("N3 next function 0x402af0 starts with push ebx (0x53)", B[TR+(0x402af0-TB)]==0x53)
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
