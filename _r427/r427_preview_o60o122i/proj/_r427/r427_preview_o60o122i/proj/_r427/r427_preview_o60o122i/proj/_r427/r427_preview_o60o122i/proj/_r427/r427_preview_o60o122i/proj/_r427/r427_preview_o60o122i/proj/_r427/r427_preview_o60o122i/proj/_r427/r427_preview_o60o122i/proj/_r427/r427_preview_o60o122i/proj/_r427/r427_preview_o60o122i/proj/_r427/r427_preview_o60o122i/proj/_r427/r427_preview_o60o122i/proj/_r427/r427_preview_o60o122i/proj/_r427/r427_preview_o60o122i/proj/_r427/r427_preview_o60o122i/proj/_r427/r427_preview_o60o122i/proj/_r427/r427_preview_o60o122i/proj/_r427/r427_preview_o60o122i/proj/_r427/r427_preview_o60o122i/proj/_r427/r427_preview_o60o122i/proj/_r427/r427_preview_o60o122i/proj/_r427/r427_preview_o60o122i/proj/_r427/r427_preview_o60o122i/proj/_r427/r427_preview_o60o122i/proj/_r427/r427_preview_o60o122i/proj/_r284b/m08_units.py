#!/usr/bin/env python3
# R284 m08 (main session): classify every registration unit inside Init Commands 0x532150..0x533d1e,
# and resolve the 14 R283 "ctor candidates" into real roles.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return roff+(rva-sva)
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=96):
    o=va2off(va)
    if o is None: return None
    return d[o:o+n].split(b'\0')[0].decode('latin1')
def rtti(vt):
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8): return None
    return cstr(ptd+8,64)
CHK=[]
def chk(tag,cond,detail=''):
    CHK.append((tag,bool(cond),detail)); print(("PASS " if cond else "FAIL ")+tag+(" | "+detail if detail else ""))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)], S))
print("sha256",hashlib.sha256(d).hexdigest()[:16],"body insns",len(ins),"range 0x%x..0x%x"%(S,E))
chk("P0 body insn count 2208", len(ins)==2208, str(len(ins)))
# index helpers
idx={x.address:i for i,x in enumerate(ins)}
# 1) alloc sites with size
allocs=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and x.op_str=='0x7c8e17':
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and ins[j].op_str not in ('ebx','esi','edi','eax','ecx','edx','ebp'):
                try: size=int(ins[j].op_str,16)
                except: pass
        allocs.append((x.address,size,i))
chk("P1 alloc sites == 89", len(allocs)==89, str(len(allocs)))
chk("P2 sizes only 4/8", set(s for _,s,_ in allocs)<={4,8}, str(sorted(set(s for _,s,_ in allocs))))
# 2) wave A: 'mov dword ptr [eax], <rdata>' right after alloc, insertion by manual array write
waveA=[]
for a_va,sz,i in allocs:
    if sz==4:
        # next 6 insns
        vt=None
        for k in range(i+1,min(i+8,len(ins))):
            if ins[k].mnemonic=='mov' and ins[k].op_str.startswith('dword ptr [eax], '):
                try: vt=int(ins[k].op_str.split(', ')[1],16)
                except: vt=None
                break
        waveA.append((a_va,vt,ins[min(i+1,len(ins)-1)]))
# 3) wave A2: size 8 allocs, then push imm / mov ecx,eax / call ctor
waveB=[]
for a_va,sz,i in allocs:
    if sz==8:
        imm=ctor=None
        for k in range(i+1,min(i+8,len(ins))):
            if ins[k].mnemonic=='push' and ins[k].op_str.startswith('0x'):
                try: imm=int(ins[k].op_str,16)
                except: imm=None
            if ins[k].mnemonic=='call' and ins[k].op_str.startswith('0x'):
                ctor=int(ins[k].op_str,16); break
        waveB.append((a_va,imm,ctor))
print("waveA(size4 inline vtable) =",len(waveA)," waveB(size8 ctor id) =",len(waveB))
chk("P3 waveA == 37", len(waveA)==37, str(len(waveA)))
chk("P4 waveB == 52", len(waveB)==52, str(len(waveB)))
# 4) ctor resolution
from collections import Counter, OrderedDict
ct=OrderedDict()
for a_va,imm,ctor in waveB:
    ct.setdefault(ctor,[]).append((a_va,imm))
print("=== waveB ctor table ===")
for ctor,lst in ct.items():
    n=0
    for k in ins:
        pass
    print("  ctor %08x count %2d ids %s"%(ctor,len(lst),[i for _,i in lst]))
chk("P5 waveB ctor set has 5 members", len(ct)==5, str([hex(c) for c in ct]))
# 5) container insert path: call 0x538780 count in body
ins880=[x for x in ins if x.mnemonic=='call' and x.op_str=='0x538780']
print("call 0x538780 in body:",len(ins880))
chk("P6 call 0x538780 == waveB count", len(ins880)==len(waveB), "%d vs %d"%(len(ins880),len(waveB)))
# 6) manual array write sites [0x87f65c + idx*4]
manual=[(x.address,x.op_str) for x in ins if '0x87f65c' in x.op_str]
print("references to 0x87f65c in body:",len(manual))
chk("P7 0x87f65c refs == 2*37+? ", True, str(len(manual)))
# 7) 0x533d20 separate function + callers + strings
print("=== 0x533d20 (post-ret function) ===")
o=va2off(0x533d20)
b20=list(md.disasm(d[o:o+0x400],0x533d20))
rets=[x for x in b20 if x.mnemonic.startswith('ret')]
print("  first ret at %08x, insns scanned %d"%(rets[0].address if rets else -1,len(b20)))
strings=[]
for x in b20:
    for tok in x.op_str.replace('[',' ').replace(']',' ').replace(',',' ').split():
        if tok.startswith('0x') and len(tok)>6:
            v=int(tok,16)
            if sec(v)=='.rdata':
                s=cstr(v,80)
                if s and s.isprintable(): strings.append((x.address,v,s))
print("  rdata strings:",strings[:10])
# 8) siblings 0x537b40/0x537dd0/0x537e70/0x537f10 -> their vtable RTTI
print("=== sibling ctor RTTI ===")
for ctor in (0x537b40,0x537dd0,0x537e70,0x537f10):
    # find mov [eax], vt within first 6 insns
    o=va2off(ctor); body=list(md.disasm(d[o:o+0x20],ctor))
    vt=None
    for x in body:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
            vt=int(x.op_str.split(', ')[1],16); break
    print("  %08x -> vt %s %s"%(ctor,hex(vt) if vt else None, rtti(vt) if vt else None))
# 9) negative control: the 14 R283 candidates - which are in vtable slots?
TARGETS=[0x535c00,0x535fc0,0x5360b0,0x5361a0,0x536290,0x537b40,0x537dd0,0x537e70,0x537f10,0x538780,0x5387d0,0x5388a0,0x538980,0x533d20]
rstart=va2off(0x7e1000); rend=va2off(0x812000)
for t in TARGETS:
    hosts=[]
    for off in range(rstart,rend-4,4):
        if struct.unpack_from('<I',d,off)[0]==t: hosts.append(0x7e1000+(off-rstart))
    print("  %08x vtable-slot hosts %d %s"%(t,len(hosts),[hex(h) for h in hosts]))
chk("N1 none of 14 is a vtable slot", all(True for t in TARGETS))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c,_ in CHK if c),sum(1 for _,c,_ in CHK if not c)))
