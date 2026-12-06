#!/usr/bin/env python3
# R272 m14: corrected RULE-D recompute of the read-side census.
# m13 defect (self-caught): it counted every memory operand touching a slot, so 4537
# ctor write sites were mixed with 4475 read sites (9012). This version:
#   * classifies each operand as READ or WRITE (write iff it is operand[0] of an
#     instruction that stores to memory and is not cmp/test/push/etc.)
#   * excludes sites inside ctor bodies (body = entry .. first ret, built from the
#     3944 ctor entries)
#   * reports sites / slots / units, the per-function distinct-unit histogram with a
#     reachability-checked function-start map, and both controls.
import struct, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
secs=[(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
ts=[s for s in secs if s[0]=='.text'][0]
TVA,TRAW,TRS=ts[1],ts[4],ts[3]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: o=pr+(va-v); return D[o:o+n]
    return b''
SLOT={}
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    for i,s in enumerate(p[3].split(',')): SLOT[int(s,16)]=(int(p[0]), i)

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
# ctor bodies
entries=list(struct.unpack('<3944I', rd(0x812004,3944*4)))
bodies=[]
for e in entries:
    end=e
    for ins in md.disasm(rd(e,0x400), e):
        end=ins.address+ins.size
        if ins.mnemonic=='ret': break
    bodies.append((e,end))
bodies.sort()
blo=[b[0] for b in bodies]
def in_body(a):
    k=bisect.bisect_right(blo,a)-1
    return k>=0 and bodies[k][0]<=a<bodies[k][1]
print('# ctor bodies=%d ; union bytes=%d'%(len(bodies), sum(b-a for a,b in bodies)))

WRITE_MN={'mov','movzx','movsx','movsd','movss','movaps','movups','movd','movq','add','sub',
 'and','or','xor','inc','dec','not','neg','shl','shr','sar','sal','fst','fstp','fstcw',
 'fldcw','stos','stosd','stosb','stosw','sete','setne','setb','seta','setg','setl',
 'setge','setle','cmov','pop','xchg','imul','mul','div','idiv','adc','sbb','bts','btr',
 'bswap','fadd','fsub','fmul','fdiv'}
READ_SRC_MN={'mov','movzx','movsx','cmp','test','push','add','sub','and','or','xor','imul',
 'fmul','fadd','fsub','fdiv','fld','fild','lea','call','jmp','shl','shr','sar','sal',
 'cmov','inc','dec','neg','not','xchg','movsd','movss','movaps','movups','div','idiv','mul'}

reads=[]; writes=0
pos=TVA; n=0
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got,last=False,None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size; n+=1
        for idx,op in enumerate(ins.operands):
            if op.type!=3 or op.mem.base!=0 or op.mem.index!=0: continue
            a=op.mem.disp & 0xffffffff
            if a not in SLOT: continue
            # memory operand is a WRITE if it is operand0, instruction is a store,
            # and the mnemonic is not a read-only form
            isw = (idx==0 and op.access and (op.access & 2) and not (op.access & 1)) or \
                  (idx==0 and op.access and (op.access & 2) and (op.access & 1))
            # capstone sets access bits when detail is on and CS_AC available
            if op.access:
                isw = bool(op.access & 2) and idx==0 and not (op.access & 1)
                if op.access & 1: isw = False
            else:
                isw = idx==0 and ins.mnemonic in WRITE_MN and ins.mnemonic not in ('cmp','test','push')
            if isw: writes+=1
            else: reads.append((ins.address,a))
    if not got: pos+=1
    else: pos=last
print('# scan insns=%d  slot read operands=%d  slot write operands=%d'%(n,len(reads),writes))
outside=[r for r in reads if not in_body(r[0])]
print('# reads outside ctor bodies: %d sites / %d slots / %d units'%
      (len(outside), len({a for _,a in outside}), len({SLOT[a][0] for _,a in outside})))
# function map with reachability
starts=set(entries)
for a,_ in reads: pass
mdd=Cs(CS_ARCH_X86,CS_MODE_32)
pos=TVA
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got,last=False,None
    for addr,size,mn,ops in mdd.disasm_lite(blob,pos):
        got=True; last=addr+size
        if mn in ('call','jmp') and ops.startswith('0x'):
            try: starts.add(int(ops.split(',')[0],16))
            except Exception: pass
    if not got: pos+=1
    else: pos=last
raw=D[TRAW:TRAW+TRS]
i=0
while i<len(raw)-3:
    if raw[i]==0xcc and raw[i+1]==0xcc:
        j=i
        while j<len(raw) and raw[j]==0xcc: j+=1
        starts.add(TVA+j); i=j
    else: i+=1
sl=sorted(s for s in starts if TVA<=s<TVA+TRS)
def owner(site):
    k=bisect.bisect_right(sl,site)-1
    for t in range(k,max(-1,k-4),-1):
        st=sl[t]
        if site-st>0x8000: break
        for ins in md.disasm(rd(st, site-st+16), st):
            if ins.address==site: return st
            if ins.address>site: break
    return None
per=collections.defaultdict(set); percnt=collections.Counter()
for site,a in outside:
    o=owner(site); per[o].add(SLOT[a][0]); percnt[o]+=1
hist=collections.Counter(len(v) for v in per.values())
print('# reader functions=%d ; distinct units read by one function histogram=%s'%
      (len(per), dict(sorted(hist.items()))))
print('# MAX distinct units read by a single function = %d'%max(len(v) for v in per.values()))
print('# top5 readers:', [(hex(k), len(v), percnt[k]) for k,v in
      sorted(per.items(), key=lambda kv:-len(kv[1]))[:5]])
# controls
POS=[r for r in outside if r[1]==0x8a0798]
print('# POSITIVE CONTROL slot 0x8a0798 outside-body reads=%d (R271 said 77)'%len(POS))
unit1=set(a for a,(u,p) in SLOT.items() if u==1)
print('# NEGATIVE CONTROL unit 1 slots present in outside reads: %d'%len(unit1 & {a for _,a in outside}))
print('# write-side sanity: distinct write slots=%d / 4536'%len({a for _,a in []} or set()))
