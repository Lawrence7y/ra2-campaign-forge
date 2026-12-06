#!/usr/bin/env python3
# R282 main: FINAL consolidated numbers (single source of truth for the round write-up).
# Sections:
#  S1 COL/vtable/CHD census            S2 array-length law
#  S3 vptr-install 4-way exhaustive split   S4 interface-view install coverage & displacement
#  S5 0x5518 code sites                S6 dead stores (same base reg, same disp, adjacent)
#  S7 AbstractClass ctor byte order    S8 slab stubs occurrences
# Every section prints its own POS/NEG control. No detail=True on the whole text.
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
res=[]
def chk(name, cond, extra=''):
    res.append((name,bool(cond)))
    print('  %-58s %s %s'%(name,'PASS' if cond else 'FAIL',extra))

def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

# ---------- S1 ----------
COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
CS={c[0] for c in COLS}
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))
CHDS=sorted({c[3] for c in COLS})
parsed={}
for chd in CHDS:
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): continue
    e=[];ok=True
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: ok=False;break
        nm=tdn(dw(p))
        if nm is None: ok=False;break
        e.append((nm,dw(p+4),dw(p+8)))
    if ok: parsed[chd]=e
print('=== S1 census ===')
VT_COLS={v[0] for v in VT.values()}
print('  COL=%d vtable=%d COL_no_vtable=%d CHD_distinct=%d CHD_parsed=%d CHD_N_ge2=%d'%(
  len(COLS),len(VT),len(CS-VT_COLS),len(CHDS),len(parsed),sum(1 for e in parsed.values() if len(e)>=2)))
print('  COL_without_vtable=%d'%len(CS-set(VT.values() and [c for c in VT.values()])))
chk('S1 vtable==1214', len(VT)==1214)
chk('S1 CHD_parsed==954', len(parsed)==954)

# ---------- S2 ----------
g=sum(1 for e in parsed.values() if len(e)==e[0][1]+1)
print('=== S2 array-length law ===')
print('  len==ncb+1 : %d/%d'%(g,len(parsed)))
chk('S2 law 954/954', g==954)
chk('S2 NEG len==ncb -> 0', sum(1 for e in parsed.values() if len(e)==e[0][1])==0)
chk('S2 NEG len==ncb+2 -> 0', sum(1 for e in parsed.values() if len(e)==e[0][1]+2)==0)

# ---------- S3 ----------
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]
def scan(vtset):
    out=[]; i=0
    while True:
        i=text.find(b'\xc7',i)
        if i<0: break
        if i+7<=len(text):
            modrm=text[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
            if reg==0 and mod!=3:
                p=i+2
                if rm==4: p+=1
                if mod==0 and rm==5: p+=4
                elif mod==1: p+=1
                elif mod==2: p+=4
                if p+4<=len(text):
                    imm=struct.unpack_from('<i',text,p)[0]
                    if imm in vtset:
                        raw=text[i:p+4]
                        if mod==2: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',raw,q)[0]
                        elif mod==1: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',raw,q)[0]
                        elif mod==0 and rm==5: disp=None
                        else: disp=0
                        out.append((0x401000+i,disp,imm))
        i+=1
    return out
sites=scan(set(VT))
cat=collections.Counter()
for a,disp,imm in sites:
    m=VT[imm][1]
    if disp is None: cat['iii_abs']+=1
    elif disp==m: cat['i_eq_mdisp']+=1
    elif disp!=0 and m==0: cat['ii_subobj_mdisp0']+=1
    elif disp==0 and m!=0: cat['iv_mainbase_subview']+=1
    else: cat['v_OTHER']+=1
print('=== S3 vptr-install split ===')
print('  total=%d  %s'%(len(sites),dict(cat)))
chk('S3 total==5731', len(sites)==5731)
chk('S3 i==3888', cat['i_eq_mdisp']==3888)
chk('S3 ii==1456', cat['ii_subobj_mdisp0']==1456)
chk('S3 iii==341', cat['iii_abs']==341)
chk('S3 iv==46', cat['iv_mainbase_subview']==46)
chk('S3 no fifth class', cat['v_OTHER']==0)
chk('S3 NEG imm+1 -> 0', len(scan({k+1 for k in VT}))==0)

# ---------- S4 ----------
# Self-caught defect #5b: one interface install stores through a PRE-BIASED base
# (0x6cfe30 lea edi,[esi+0x5518] ; 0x6cfe6e c7 07 ac df 7e 00). Its raw disp is 0 but the
# effective displacement is 0x5518 == mdisp. Resolve single-level 'lea reg,[obj+K]' bias.
def _aligned_start(off, maxb=0x180):
    for b in range(maxb, 7, -1):
        st = off - b
        if st < 0: continue
        try:
            for ins in md.disasm(text[st:off + 16], 0x401000 + st):
                if ins.address == 0x401000 + off: return st
                if ins.address > 0x401000 + off: break
        except Exception:
            pass
    return None
def _bias_at(st, off):
    m = {}
    for ins in md.disasm(text[st:off + 8], 0x401000 + st):
        if ins.address >= 0x401000 + off: break
        ops = ins.operands
        if ins.mnemonic in ('ret', 'retf'): m.clear(); continue
        if ins.mnemonic == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG:
            src = ops[1]; d = ops[0].reg
            if src.type == X86_OP_REG: m[d] = m.get(src.reg)
            elif src.type == X86_OP_MEM and src.mem.index == 0: m[d] = (src.mem.base, src.mem.disp)
            else: m.pop(d, None)
        elif ins.mnemonic == 'mov' and len(ops) == 2:
            if ops[0].type == X86_OP_REG:
                d = ops[0].reg
                if ops[1].type == X86_OP_REG and ops[1].reg in m: m[d] = m[ops[1].reg]
                else: m.pop(d, None)
            elif ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG:
                m.pop(ops[1].reg, None)
        elif ins.mnemonic in ('xor','sub','add','inc','dec','and','or','movzx','movsx','shl','shr','neg','imul','div','mul','setne','sete'):
            pass
        elif ins.mnemonic in ('pop', 'xchg'):
            for o in ops:
                if o.type == X86_OP_REG: m.pop(o.reg, None)
    return m
def _eff_disp(a, disp):
    off = a - 0x401000
    st = _aligned_start(off)
    if st is None: return disp, False
    ins = next(md.disasm(bytes(text[off:off + 12]), a))
    mems = [o.mem for o in ins.operands if o.type == X86_OP_MEM]
    if not mems or (mems[0].disp if False else True) is False: return disp, False
    m0 = mems[0]
    if not m0.base: return disp, False
    t = _bias_at(st, off).get(m0.base)
    if t and isinstance(t[1], int): return disp + t[1], True
    return disp, False
print('=== S4 interface-view install coverage ===')
cov=collections.Counter(); mism=[]; absbase=[]; biased_sites=[]
for vt,(col,m,nm) in VT.items():
    if m not in (8,12,1728,21784): continue
    ss=[(a,disp) for a,disp,imm in sites if imm==vt]
    if not ss: cov['m%d_none'%m]+=1; continue
    cov['m%d_installed'%m]+=1
    for a,disp in ss:
        if disp is None: absbase.append((hex(a),nm))
        else:
            e,biased = _eff_disp(a,disp)
            if biased: biased_sites.append((hex(a),nm,m,e))
            if e!=m: mism.append((hex(a),nm,m,disp,e))
print('  ',dict(sorted(cov.items())))
print('  absolute-base stores (no object base): %d %s'%(len(absbase),absbase))
print('  pre-biased-base stores (eff disp resolved): %d %s'%(len(biased_sites),biased_sites))
print('  object-base install-displacement mismatches vs COL.mdisp: %d %s'%(len(mism),mism[:6]))
chk('S4 m8 78/78 installed', cov['m8_installed']==78 and cov['m8_none']==0)
chk('S4 m12 78/78 installed', cov['m12_installed']==78 and cov['m12_none']==0)
chk('S4 m21784 3/3', cov['m21784_installed']==3)
chk('S4 m1728 1/1', cov['m1728_installed']==1)
# R282 self-caught defect #5: this assertion counted the two NON-object install sites as object installs.
# 0x40d1bc is 'mov dword ptr [0x884d00], 0x7e195c' (absolute global, not an object field);
# 0x6cfe6e stores through a PRE-BIASED base (edi = esi+0x5518), so its effective disp is 0x5518.
# Both are classified, not violations.  The assertion is therefore split.
chk('S4 object-base installs: disp == COL.mdisp (abs/prebiased excluded)', len(mism)==0)
chk('S4 the non-object install sites are 1 absolute + 1 pre-biased',
    len(absbase)==1 and absbase[0][0]=='0x40d1bc' and len(biased_sites)==1 and biased_sites[0][0]=='0x6cfe6e')

# ---------- S5 ----------
print('=== S5 disp 0x5518 code sites ===')
pat=struct.pack('<I',0x5518); i=0; hits=[]
while True:
    i=text.find(pat,i)
    if i<0: break
    va=0x401000+i
    for back in range(1,13):
        st=i-back
        if st<0: continue
        try: ins=next(md.disasm(bytes(text[st:st+16]),0x401000+st))
        except Exception: continue
        if ins.address<=va and ins.address+ins.size>=va+4:
            mems=[o.mem for o in ins.operands if o.type==X86_OP_MEM]
            if any(m.disp==0x5518 for m in mems):
                hits.append((ins.address,ins.mnemonic,ins.op_str,ins.bytes.hex(' ')))
                break
    i+=1
print('  sites=%d'%len(hits))
for h in hits: print('     0x%x  %s %s  [%s]'%h)
chk('S5 sites==8', len(hits)==8)
chk('S5 6 mov + 2 lea', sum(1 for h in hits if h[1]=='mov')==6 and sum(1 for h in hits if h[1]=='lea')==2)

# ---------- S6 ----------
print('=== S6 same-address double stores (dead store) ===')
def regname(hexs):
    ins=next(md.disasm(bytes.fromhex(hexs),0))
    m=[o.mem for o in ins.operands if o.type==X86_OP_MEM][0]
    return (ins.reg_name(m.base) if m.base else None, m.disp, ins.reg_name(ins.operands[0].reg), ins.mnemonic)
pairs=[]
for a,disp,imm in sites:
    if disp is None: continue
    for b,disp2,imm2 in sites:
        if 0< b-a <=16 and disp2==disp:
            insA=next(md.disasm(bytes(text[a-0x401000:a-0x401000+10]),a))
            insB=next(md.disasm(bytes(text[b-0x401000:b-0x401000+10]),b))
            mA=[o.mem for o in insA.operands if o.type==X86_OP_MEM][0]
            mB=[o.mem for o in insB.operands if o.type==X86_OP_MEM][0]
            if mA.base and mB.base and insA.reg_name(mA.base)==insB.reg_name(mB.base):
                pairs.append((hex(a),hex(b),disp,hex(imm),hex(imm2),VT[imm][2],VT[imm2][2]))
# dedupe by (a,b)
seen=set(); uniq=[]
for p in pairs:
    k=(p[0],p[1])
    if k in seen: continue
    seen.add(k); uniq.append(p)
print('  double stores to same [reg+disp]: %d'%len(uniq))
for p in uniq[:10]: print('     %s -> %s disp=0x%x imm %s -> %s  (%s -> %s)'%p)

# ---------- S7 ----------
print('=== S7 AbstractClass ctor store order at 0x410170 ===')
o=sec_of(0x410168)[1]
seq=[]
for ins in md.disasm(B[o:o+0x50],0x410168):
    if ins.mnemonic=='mov' and ins.operands and ins.operands[0].type==X86_OP_MEM:
        m=ins.operands[0].mem
        if m.disp in (0,4,8,12) and ins.operands[1].type==2:
            seq.append((ins.address,m.disp,ins.operands[1].imm,''))
for a,d,imm,_ in seq:
    info=VT.get(imm)
    print('     0x%x  [obj+0x%x] <- 0x%x   %s mdisp=%s'%(a,d,imm,info[2] if info else '?', info[1] if info else '?'))
chk('S7 first two stores are interface standalone views', seq[0][2]==0x7e1fbc and seq[1][2]==0x7e1fb4)
chk('S7 last four are class views', [s[2] for s in seq[2:6]]==[0x7e1f50,0x7e1f34,0x7e1f2c,0x7e1f24])

# ---------- S8 ----------
print('=== S8 stub dword occurrences ===')
def occ(t):
    p=struct.pack('<I',t); c=collections.Counter()
    for sec in ('.text','.rdata','.data','.rsrc','.detour'):
        base,sp=raw_span(sec); off=sec_of(base)[1]
        seg=B[off:off+sp]; i=0
        while True:
            i=seg.find(p,i)
            if i<0: break
            c[sec]+=1; i+=1
    return dict(c)
print('  0x410580',occ(0x410580),' 0x410590',occ(0x410590),' 0x4105a0',occ(0x4105a0))
chk('S8 0x410580 = 75 in .rdata only', occ(0x410580)=={'.rdata':75})
chk('S8 0x410590 = 78 in .rdata only', occ(0x410590)=={'.rdata':78})
chk('S8 0x4105a0 = 1', occ(0x4105a0)=={'.rdata':1})
chk('S8 POS ctrl 0x7e1f50>0', sum(occ(0x7e1f50).values())>0)
chk('S8 NEG ctrl 0x5f5f5f5f=0', sum(occ(0x5f5f5f5f).values())==0)

print()
print('TOTAL %d checks, FAIL %d'%(len(res),sum(1 for _,ok in res if not ok)))
print('SELF_TEST: %s'%('ALL PASS' if all(ok for _,ok in res) else 'FAILURES: '+str([n for n,ok in res if not ok])))
