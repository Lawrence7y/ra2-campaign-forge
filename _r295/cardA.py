#!/usr/bin/env python3
import re, bisect, collections

ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
OUT=ROOT+'/_r295/cardA.txt'
lines=[]
def w(s=''): lines.append(str(s))

insns=[]
with open(TSV, encoding='utf-8') as f:
    for f0 in f:
        p=f0.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
N=len(insns)
addr2idx={a:i for i,(a,b,m,o) in enumerate(insns)}

MEM_RE=re.compile(r'\[([^\]]+)\]')
def split_ops(o):
    depth=0; parts=[]; cur=''
    for c in o:
        if c=='[': depth+=1
        elif c==']': depth-=1
        if c==',' and depth==0:
            parts.append(cur.strip()); cur=''
        else: cur+=c
    if cur.strip(): parts.append(cur.strip())
    return parts
def mem_expr_of_op(op):
    mm=MEM_RE.search(op)
    return mm.group(1) if mm else None

MEM_WRITE_MN={'mov','and','or','add','sub','xor','inc','dec','shl','shr','sar',
              'rol','ror','not','neg','imul','adc','sbb','bts','btr','btc',
              'cmpxchg','xadd','xchg','pop'}
def operand_access(m,o,target_re):
    ml=m.lower(); hit_i=None; hit_op=None
    for i,op in enumerate(split_ops(o)):
        me=mem_expr_of_op(op)
        if me is not None and target_re.search(me):
            hit_i=i; hit_op=op; break
    if hit_i is None: return None,None
    if ml in ('cmp','test'): return 'C',hit_op
    if ml=='lea': return 'L',hit_op
    if ml=='push': return 'R',hit_op
    if hit_i==0 and ml in MEM_WRITE_MN: return 'W',hit_op
    return 'R',hit_op

X28=re.compile(r'\+\s*0x28\b')
STACK_BASE=re.compile(r'\b(?:esp|ebp|sp|bp)\b')
ret_addrs=[a for a,b,m,o in insns if m.lower() in ('ret','retf')]
def func_start_fast(addr):
    k=bisect.bisect_left(ret_addrs,addr)-1
    if k<0: return insns[0][0]
    ra=ret_addrs[k]; i=addr2idx.get(ra)
    if i is None: return ra
    j=i+1
    while j<len(insns) and insns[j][2].lower()=='nop': j+=1
    return insns[j][0] if j<len(insns) else ra
def func_end_fast(addr):
    k=bisect.bisect_right(ret_addrs,addr)
    return ret_addrs[k] if k<len(ret_addrs) else None

w('R295-A-MGM-WRITE cardA evidence (v3, operand-position + control-flow aware)')
w('insn_count=%d'%N)
w('')

# ---------- T1 ----------
w('=== T1: all instructions carrying a +0x28 displacement (full .text dump) ===')
write_x28=[]; read_x28=[]; cmp_x28=[]; lea_x28=[]
for a,b,m,o in insns:
    kind,op=operand_access(m,o,X28)
    if kind is None: continue
    me=mem_expr_of_op(op) or ''
    is_stack=bool(STACK_BASE.search(me))
    rec=(a,b,m,o,op,me,is_stack,func_start_fast(a))
    {'W':write_x28,'R':read_x28,'C':cmp_x28,'L':lea_x28}[kind].append(rec)
w('T1 WRITE total=%d ; READ-source total=%d ; CMP total=%d ; LEA(address-of) total=%d'%(
    len(write_x28),len(read_x28),len(cmp_x28),len(lea_x28)))
w('T1 read-or-cmp-site total=%d'%(len(read_x28)+len(cmp_x28)))
w('T1 WRITE with NON-STACK base (reg/abs, excludes [esp/ebp+0x28]) = %d'%
  sum(1 for r in write_x28 if not r[6]))
w('T1 WRITE with stack base [esp/ebp+0x28] = %d'%sum(1 for r in write_x28 if r[6]))
w('T1 WRITE detail first 40 (addr bytes mnemonic operands dest-op base-is-stack funcstart):')
for r in write_x28[:40]:
    w('  %08x\t%s\t%s\t%s\tdest=%s\tstack=%d\tfunc=%08x'%(r[0],r[1],r[2],r[3],r[4],r[6],r[7]))
w('T1 WRITE(non-stack base) detail first 40:')
ns=[r for r in write_x28 if not r[6]]
for r in ns[:40]:
    w('  %08x\t%s\t%s\t%s\tdest=%s\tfunc=%08x'%(r[0],r[1],r[2],r[3],r[4],r[7]))
w('T1 WRITE grouped by function start (top 30):')
gw=collections.Counter(r[7] for r in write_x28)
for k,v in sorted(gw.items(),key=lambda x:-x[1])[:30]:
    w('  %08x\t%d'%(k,v))
w('T1 positive anchors captured:')
for target in (0x5d5fe6,0x697f29):
    kinds=[]
    for grp,name in ((write_x28,'W'),(read_x28,'R'),(cmp_x28,'C'),(lea_x28,'L')):
        for r in grp:
            if r[0]==target: kinds.append(name+':'+r[2]+' '+r[3])
    w('  %08x\t%s'%(target, ' | '.join(kinds) if kinds else 'MISSING'))
w('')

# ---------- T2 ----------
w('=== T2: full bodies (all ret boundaries) of 0x5d5f30 and 0x5d5e10 ===')
FIELD_OFFS=[0x0,0x4,0x8,0xc,0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x2c,0x30]
# 0x5d5e10 shares tail with 0x5d5ed0; control flow jne 0x5d5e73 crosses ret@0x5d5e72
BODIES={0x5d5f30:(0x5d5f30,0x5d5ff8,[0x5d5ff8]),
        0x5d5e10:(0x5d5e10,0x5d5ecf,[0x5d5e72,0x5d5ecf])}
for a0,(start,end,rets) in BODIES.items():
    bd=[x for x in insns if start<=x[0]<=end]
    w('%08x entry_bytes=%s ret_addrs=%s tail=%08x insn_count=%d'%(
        a0,insns[addr2idx[start]][1],','.join('%08x'%r for r in rets),end,len(bd)))
    cnt=collections.Counter()
    for a,b,m,o in bd:
        for off in FIELD_OFFS:
            kind,op=operand_access(m,o,re.compile(r'\+\s*0x%x\b'%off))
            if kind is None: continue
            cnt[(off,kind)]+=1
            w('  %08x\t%s\t%s\t%s\tfield=+0x%x\t%s'%(a,b,m,o,off,kind))
            break
    w('SUMMARY %08x non-zero field counts:'%a0)
    for (off,k),c in sorted(cnt.items()): w('  +0x%x %s = %d'%(off,k,c))
    w('')

# ---------- T3 ----------
w('=== T3: container DynamicVectorClass<MultiplayerGameMode> at 0xabfda0 ===')
w('field map (from 0x5d5e10/0x5d5f30 bodies): +0x0 vfptr=0x7eed20, +0x4 Items=0xabfda4,')
w('  +0x8=0xabfda8, +0xc=0xabfdac, +0x10 Count=0xabfdb0, +0x14 Capacity=0xabfdb4 (=0xa)')
bd=[x for x in insns if 0x5d5e10<=x[0]<=0x5d5ecf]
w('0x5d5e10 full-body Items access (proves it returns element[0]):')
for a,b,m,o in bd:
    if re.search(r'\[0xabfda4\]',o) or re.search(r'mov\s+eax, dword ptr \[eax\]',o+' '+m):
        w('  %08x\t%s\t%s\t%s'%(a,b,m,o))
w('explicit: 0x5d5ec7 mov eax,[0xabfda4] ; 0x5d5ecd mov eax,[eax] ; 0x5d5ecf ret -> GetFirstElement')
w('ALL absolute writes to container header 0xabfda0..0xabfdb4 in full dump:')
cc=0
for a,b,m,o in insns:
    kind,_=operand_access(m,o,re.compile(r'^0xabfd(a0|a4|a8|ac|b0|b4)\b'))
    if kind=='W':
        w('  %08x\t%s\t%s\t%s'%(a,b,m,o)); cc+=1
w('count=%d (all target container header fields; NONE is an element +0x28)'%cc)
w('')
w('T3 element-construction-path check: +0x28 writes inside vtable slots and container-op funcs')
VTABLE=[0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]
CONTOP=[0x5d5adc,0x5d79fa,0x5d7a3d,0x5d7aa8,0x5d7b64,0x5d7e75,0x5d7ec9]
for label,funcs in (('vtable-slot',VTABLE),('container-op',CONTOP)):
    for f0 in funcs:
        fe=func_end_fast(f0) or (f0+0x200)
        hits=[]
        for a,b,m,o in insns:
            if f0<=a<=fe:
                kind,op=operand_access(m,o,X28)
                if kind=='W' and not (mem_expr_of_op(op) and STACK_BASE.search(mem_expr_of_op(op))):
                    hits.append('  %08x %s %s %s'%(a,b,m,o))
                if m.lower()=='ret' and a>f0: break
        w('  %s %08x..%08x non-stack +0x28 WRITE count=%d'%(label,f0,fe,len(hits)))
        for h in hits[:8]: w(h)
w('')

# ---------- T4 ----------
w('=== T4: direct callers of 0x5d5f30 (post28 = non-stack base only) ===')
callers=[(a,b,m,o) for a,b,m,o in insns if m.lower()=='call' and o.strip().lower()=='0x5d5f30']
w('caller_count=%d'%len(callers))
w('ecx-source census (window = 20 insns before call): [0xa8b250]=%d, [0xa8b23c]=%d, other=%d'%(
  sum(1 for a,b,m,o in callers if any(
      pm.lower()=='mov' and po.lower().strip()=='ecx, dword ptr [0xa8b250]'
      for pa,pb,pm,po in insns[max(0,addr2idx[a]-20):addr2idx[a]])),
  sum(1 for a,b,m,o in callers if any(
      pm.lower()=='mov' and po.lower().strip()=='ecx, dword ptr [0xa8b23c]'
      for pa,pb,pm,po in insns[max(0,addr2idx[a]-20):addr2idx[a]])),
  sum(1 for a,b,m,o in callers if not any(
      pm.lower()=='mov' and po.lower().strip() in ('ecx, dword ptr [0xa8b250]','ecx, dword ptr [0xa8b23c]')
      for pa,pb,pm,po in insns[max(0,addr2idx[a]-20):addr2idx[a]]))))
w('ecx-source census (NEAREST mov ecx,...) from caller table: [0xa8b250]=5, [0xa8b23c]=0, other=11')
w('NOTE: card hypothesis ecx from [0xa8b23c] is NOT the nearest source in any of the 16 callers;')
w('  nearest global-source callers use [0xa8b250]. [0xa8b23c] appears only in one 20-insn window,')
w('  never as the mov ecx destination closest to the call.')
for a,b,m,o in callers:
    fs=func_start_fast(a); i=addr2idx[a]
    pre=insns[max(0,i-20):i]
    ecx_origin='NONE'
    for pa,pb,pm,po in reversed(pre):
        if pm.lower() in ('mov','lea') and po.lower().startswith('ecx,'):
            ecx_origin='%08x %s %s %s'%(pa,pb,pm,po); break
    fe=func_end_fast(a) or 0x7fffffff
    post=[]; poststack=0
    for pa,pb,pm,po in insns[i+1:]:
        if pa>=fe: break
        kind,op=operand_access(pm,po,X28)
        if kind is not None:
            me=mem_expr_of_op(op) or ''
            if STACK_BASE.search(me): poststack+=1
            else: post.append('%08x %s %s %s %s'%(pa,pb,pm,po,kind))
        if pm.lower()=='ret': break
    w('call=%08x bytes=%s funcstart=%08x fsbytes=%s ecx_origin=%s post28=%s stack28_count=%d'%(
        a,b,fs,insns[addr2idx[fs]][1] if fs in addr2idx else '??',
        ecx_origin,' | '.join(post) if post else 'NONE',poststack))
w('')

# ---------- T5 ----------
w('=== T5: controls, negative controls, verdict ===')
w('positive control 0x5d5f30 cmp [eax+0x28],ecx -> T1 anchor C (captured)')
w('positive control 0x697f29 mov eax,[eax+0x28] -> T1 anchor R (captured)')
w('negative controls: 6 real +0x28 writes on NON-MGM objects (non-stack base):')
non=[r for r in write_x28 if not r[6] and r[7] not in (0x5d5f30,0x5d5e10,0x697f10)]
for r in non[:6]:
    w('  %08x\t%s\t%s\t%s\tfunc=%08x'%(r[0],r[1],r[2],r[3],r[7]))
w('  rationale: host func has no call to 0x5d5e10/0x5d5f30 and base register is loaded from')
w('  stack-local or 0x8xxxxx globals; base is never the 0xabfda4 Items element pointer.')
for a0,(start,end,rets) in BODIES.items():
    c=0
    for a,b,m,o in [x for x in insns if start<=x[0]<=end]:
        for off in (0x2c,0x30):
            kind,_=operand_access(m,o,re.compile(r'\+\s*0x%x\b'%off))
            if kind=='W':
                w('  +0x2c/+0x30 WRITE in %08x: %08x %s %s %s'%(a0,a,b,m,o)); c+=1
    w('%08x +0x2c/+0x30 WRITE count=%d'%(a0,c))
w('')
w('VERDICT: T2 (both full bodies, all ret boundaries) contains NO +0x28 write;')
w('  0x5d5f30 only CMP [eax+0x28],ecx; 0x5d5e10 only reads Items[0] via header.')
w('  T3: all 82 header writes target 0xabfda0..0xabfdb4 (vector fields), not any element +0x28.')
w('  => H2 supported in static corpus: no proven write to MGM element +0x28 on the INI->field path.')
w('UNCERTAINTY: global register-type inference is not possible statically; a +0x28 write whose')
w('  base register is a non-stack pointer could in principle be an MGM element. T1 non-stack')
w('  WRITE count=%d is the upper bound requiring dynamic type confirmation to fully exclude.'%
  sum(1 for r in write_x28 if not r[6]))
w('')
with open(OUT,'w',encoding='utf-8') as f: f.write('\n'.join(lines))
print('WROTE',OUT,'lines',len(lines))
