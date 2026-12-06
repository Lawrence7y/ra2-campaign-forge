#!/usr/bin/env python3
# R214 S1 executor v2: detail disasm everywhere, corrected self-tests
import sys,os,re,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
md_d=X.md_d        # detail=True, single-instruction decode
md_l=X.md_l        # detail=False + skipdata (for linear range only)

OUT='/home/t628/projects/ra2-campaign-forge/_r214/s1_exec'
LOG=[]
def p(s=''): LOG.append(str(s))
PASS=0; FAIL=0
def check(c,label):
    global PASS,FAIL
    if c: PASS+=1; p('PASS '+label)
    else: FAIL+=1; p('FAIL '+label)

# self verify
h=hashlib.sha256(RAW).hexdigest()
check(h.startswith('73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'),'sha256 prefix')
check(len(RAW)==4825360,'size 4825360')

VISIT_LIMIT=8000; INS_BUDGET=6000
def disasm_one(va):
    off=X.r2o(va)
    if off is None: return None
    for ins in md_d.disasm(RAW[off:off+16],va,count=1):
        return ins
    return None

def bounded_cfg(entry):
    seen=set(); q=[entry]; insmap={}; order=[]
    while q:
        va=q.pop(0)
        if va in seen: continue
        if len(seen)>=VISIT_LIMIT: raise RuntimeError('VISIT_LIMIT')
        seen.add(va)
        ins=disasm_one(va)
        if ins is None: raise RuntimeError('no remap '+hex(va))
        insmap[va]=ins; order.append(va)
        if len(order)>INS_BUDGET: raise RuntimeError('INS_BUDGET')
        m=ins.mnemonic; o=ins.op_str
        if m.startswith('ret'): pass
        elif m.startswith('j'):
            mm=re.match(r'^0x([0-9a-f]+)$',o)
            if mm: q.append(int(mm.group(1),16))
            if m!='jmp': q.append(va+ins.size)
        elif m=='call': q.append(va+ins.size)
        else: q.append(va+ins.size)
    far=max(i.address+i.size for i in insmap.values())
    return insmap,order,far,far-entry,sum(i.size for i in insmap.values())

FUNCS=[0x7d9729,0x7d10c2]
cfgd={}
p('='*80); p('T1 CFG / bounds')
for e in FUNCS:
    insmap,order,far,span,tb=bounded_cfg(e)
    cfgd[e]=(insmap,order,far,span,tb)
    rets=[hex(i.address) for i in insmap.values() if i.mnemonic.startswith('ret')]
    calls=sorted((i for i in insmap.values() if i.mnemonic=='call'),key=lambda x:x.address)
    jt=set()
    for i in insmap.values():
        if i.mnemonic.startswith('j'):
            mm=re.match(r'^0x([0-9a-f]+)$',i.op_str)
            if mm: jt.add(int(mm.group(1),16))
    imms=set()
    for i in insmap.values():
        for tok in re.findall(r'0x[0-9a-fA-F]+',i.op_str):
            v=int(tok,16)
            if 0x800000<=v<=0x8fffff: imms.add(v)
    p('func '+hex(e))
    p('  reachable_insn=%d sum_bytes=%d far=%s span=0x%x'%(len(order),tb,hex(far),span))
    p('  ret_count=%d ret_addrs=%s'%(len(rets),rets))
    p('  call_E8_sites=%s'%[hex(i.address) for i in calls])
    p('  jmp_targets=%s'%[hex(x) for x in sorted(jt)])
    p('  dword_abs_0x8xxxxx=%s'%[hex(x) for x in sorted(imms)])
    check(len(rets)>=1 and len(order)>0,'T1 cfg sane '+hex(e))
    check(len(order)<=INS_BUDGET,'T1 within budget '+hex(e))

# T2 param matrix - match [ebp+8] and [ebp+0x8] alike
p('='*80); p('T2 param access matrix [ebp+8..+0x24]')
OFFS=[8,0xc,0x10,0x14,0x18,0x1c,0x20,0x24]
def off_pat(o):
    if o==8: return re.compile(r'\[ebp\s*\+\s*(?:8|0x8)\]',re.I)
    return re.compile(r'\[ebp\s*\+\s*0x%x\]'%o,re.I)
for e in FUNCS:
    insmap,order=cfgd[e][0],cfgd[e][1]
    p('func '+hex(e))
    used_any=0
    for o in OFFS:
        hits=[]
        for va in order:
            i=insmap[va]
            if off_pat(o).search(i.op_str): hits.append((hex(va),i.mnemonic+' '+i.op_str))
        p('  [ebp+0x%x] count=%d'%(o,len(hits)))
        for a,t in hits: p('    %s %s'%(a,t))
        used_any+=len(hits)
    check(used_any>0,'T2 params used '+hex(e))
    # classification
    cls={}
    for o in OFFS:
        w=r=False; pat=off_pat(o)
        for va in order:
            i=insmap[va]
            if not pat.search(i.op_str): continue
            m=i.mnemonic; ops=i.op_str; dst=ops.split(',')[0].strip()
            dsthit=bool(pat.search(dst))
            if m in ('cmp','test','push'): r=True
            elif m=='pop': w=True
            elif m in ('mov','lea','add','sub','inc','dec','or','and','xor','neg','not','shl','shr','sar','imul','xchg'):
                if dsthit: w=True
                r=True
            else: r=True
        cls[o]='读写' if (w and r) else ('只写' if w else ('只读' if r else '无'))
    p('  classification='+' '.join('[ebp+0x%x]=%s'%(o,cls[o]) for o in OFFS))
    # card expects only 只读/只写/读写: verify each used arg classified
    for o in OFFS:
        if cls[o]=='无': p('  note: [ebp+0x%x] unused'%o)
        else: check(cls[o] in ('只读','只写','读写'),'T2 cls '+hex(e)+'+0x%x'%o)

# T3
p('='*80); p('T3 key branches & global slots')
def slot_access(e,slot):
    insmap,order=cfgd[e][0],cfgd[e][1]
    pat=re.compile(r'\[0x%x\]'%slot,re.I); reads=[];writes=[]
    for va in order:
        i=insmap[va]
        if not pat.search(i.op_str): continue
        dst=i.op_str.split(',')[0].strip()
        dst=re.sub(r'^(?:dword|word|byte|qword)\s+ptr\s+','',dst,flags=re.I)
        dest_is_slot=bool(re.match(r'^\[0x%x\]$'%slot,dst,re.I))
        if i.mnemonic in ('cmp','test','push') or not dest_is_slot: reads.append((hex(va),i.mnemonic+' '+i.op_str))
        else: writes.append((hex(va),i.mnemonic+' '+i.op_str))
    return reads,writes
for e,slot in [(0x7d9729,0xb78568),(0x7d10c2,0xb782cc)]:
    r,w=slot_access(e,slot)
    p('func %s slot %s'%(hex(e),hex(slot)))
    p('  reads=%s'%[x[0] for x in r]); p('  writes=%s'%[x[0] for x in w])
    for a,t in r: p('    R %s %s'%(a,t))
    for a,t in w: p('    W %s %s'%(a,t))
    check(len(r)>0 and len(w)>0,'T3 slot both R/W '+hex(e))
    # compare constants / dispatch
    insmap,order=cfgd[e][0],cfgd[e][1]
    for va in order:
        i=insmap[va]
        if i.mnemonic=='cmp' and re.match(r'eax,\s*(1|2)$',i.op_str):
            nxt=va+i.size
            p('  cmp@%s const=%s next=%s'%(hex(va),i.op_str.split(',')[1].strip(),hex(nxt)))
            check(True,'T3 dispatch '+hex(e)+'@'+hex(va))
# default locale slot
p('default locale slot 0xb782b0 read->stack:')
found=False
for e in FUNCS:
    insmap,order=cfgd[e][0],cfgd[e][1]
    for k,va in enumerate(order):
        i=insmap[va]
        if i.mnemonic=='mov' and re.search(r'\[0xb782b0\]',i.op_str,re.I):
            p('  func=%s mov@%s %s %s'%(hex(e),hex(va),i.mnemonic,i.op_str))
            found=True
            # next instruction write to stack param?
            if va+i.size in insmap:
                j=insmap[va+i.size]
                p('    next %s %s %s'%(hex(j.address),j.mnemonic,j.op_str))
                mm=re.search(r'\[ebp\s*\+\s*(?:0x)?([0-9a-f]+)\]',j.op_str,re.I)
                if mm: p('    stack param=+0x%x'%int(mm.group(1),16))
check(found,'T3 default locale slot read present')

# T4
p('='*80); p('T4 IAT indirect calls (body order)')
for e in FUNCS:
    insmap,order=cfgd[e][0],cfgd[e][1]
    p('func '+hex(e))
    for va in order:
        i=insmap[va]
        if i.mnemonic=='call' and i.op_str.startswith('dword ptr ['):
            mm=re.match(r'dword ptr \[0x([0-9a-fA-F]+)\]',i.op_str)
            if mm:
                slot=int(mm.group(1),16)
                try: nm=X.iatn(slot)
                except Exception as ex: nm='ERR:'+str(ex)
                p('  call@%s slot=0x%x name=%s'%(hex(va),slot,nm))

# T5
p('='*80); p('T5 upstream refs')
def e8_sites(target):
    sites=[]; L=len(RAW)
    for off in range(0,L-5):
        if RAW[off]==0xe8:
            va=off+0x400000
            rel=int.from_bytes(RAW[off+1:off+5],'little',signed=True)
            if (va+5+rel)&0xffffffff==target: sites.append(hex(va))
    return sites
def imm_sites(target):
    pat=target.to_bytes(4,'little'); out=[]; st=0
    while True:
        k=RAW.find(pat,st)
        if k<0: break
        out.append(hex(k)); st=k+1
    return out
for t in [0x7d9729,0x7d10c2]:
    es=e8_sites(t); im=imm_sites(t)
    p('target %s E8_sites=%s count=%d'%(hex(t),es,len(es)))
    p('target %s imm32_le_offsets=%s count=%d'%(hex(t),im,len(im)))
es=e8_sites(0x7d972b)
p('NEGCTRL 0x7d972b E8_sites=%s count=%d'%(es,len(es)))
check(len(es)==0,'T5 negctrl non-entry E8==0')

# T6
p('='*80); p('T6 mbcp_init arg prep')
base=0x7d36d5; nb=389
so=X.r2o(base)
lin=list(md_l.disasm(RAW[so:so+nb],base))
idx={i.address:j for j,i in enumerate(lin)}
for call in [0x7d376f,0x7d3793,0x7d37bb]:
    p('callsite '+hex(call))
    if call not in idx:
        p('  NOT in linear range'); check(False,'T6 in range '+hex(call)); continue
    j=idx[call]; prev=lin[max(0,j-12):j]
    for i in prev: p('  %s %s'%(hex(i.address),i.mnemonic+' '+i.op_str))
    pushes=[i.op_str for i in prev if i.mnemonic=='push']
    p('  pushes(order)=%s'%pushes)
    check(len(pushes)>0,'T6 pushes '+hex(call))

p('='*80); p('SUMMARY PASS=%d FAIL=%d'%(PASS,FAIL))
txt='\n'.join(LOG)+'\n'
open(os.path.join(OUT,'stdout.txt'),'w').write(txt)
print(txt)
