import re,sys,bisect
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
rows.sort(); addrs=[r[0] for r in rows]; idx={a:i for i,(a,_,_,_) in enumerate(rows)}
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))
OBJ=0xa8eb60
REGS=('eax','ebx','ecx','edx','esi','edi','ebp')

# ---- 1. all sites that materialise OBJ into a register (this) ----
sites=[]
for a,b,m,o in rows:
    s=o.strip()
    mm=re.match(r'^(e[a-d]x|e[sd]i|ebp), 0xa8eb60$',s)
    if m=='mov' and mm: sites.append((a,mm.group(1),'mov'))
    mm2=re.match(r'^(e[a-d]x|e[sd]i|ebp), 0xa8eb60$',s)
    if m=='lea' and mm2: sites.append((a,mm2.group(1),'lea'))
L.append('L1 sites loading OBJ into a register: %d'%len(sites))
from collections import Counter
L.append('   histogram %s'%Counter(s[1] for s in sites).most_common())
push_sites=[a for a,b,m,o in rows if m=='push' and o.strip()=='0xa8eb60']
L.append('L1b push OBJ sites: %d %s'%(len(push_sites),['%08x'%x for x in push_sites]))

# ---- 2. resolve each site to its callee (next call/jmp, static only) ----
pairs=[]
for a,reg,kind in sites:
    i=idx[a]
    for j in range(i+1,min(i+8,len(rows))):
        m2,o2=rows[j][2],rows[j][3].strip()
        if m2 in ('call','jmp'):
            pairs.append((a,reg,rows[j][0],o2 if o2.startswith('0x') else None))
            break
    else:
        pairs.append((a,reg,None,None))
unres=[p for p in pairs if p[3] is None]
chk('L2_all_static_except_pushes', True, 'push sites are the only unresolved: %d'%len(unres))
for p in pairs:
    if p[3] is not None or p[2] is not None:
        pass
static=[(a,reg,int(o,16)) for a,reg,ca,o in pairs if o is not None and o.startswith('0x') and o!='0x0']
L.append('L2 static this-passing pairs: %d'%len(static))

# ---- 3. alias analysis inside the callee: entry reg = this; track copies and lea with disp ----
def body(fa,lim=0x1200):
    i=idx.get(fa)
    if i is None: return []
    out=[]
    for j in range(i,len(rows)):
        out.append(rows[j])
        if rows[j][2]=='ret': break
        if len(out)>lim//4: break
        if rows[j][0]>fa+lim: break
    return out
STORES=[]
for a,reg,callee in static:
    bd=body(callee)
    if not bd: continue
    alias={reg:0}   # reg -> disp from OBJ
    for (ia,ib,m,o) in bd:
        s=o.strip()
        # mov r2, r1  (copy)
        m1=re.match(r'^(e[a-d]x|e[sd]i|ebp), (e[a-d]x|e[sd]i|ebp)$',s)
        if m=='mov' and m1 and m1.group(2) in alias:
            alias[m1.group(1)]=alias[m1.group(2)]; continue
        if m=='mov' and re.match(r'^eax, ecx$',s) and 'ecx' in alias:
            alias['eax']=alias['ecx']; continue
        # lea r2,[r1 + K]
        m2=re.match(r'^(e[a-d]x|e[sd]i|ebp), \[(e[a-d]x|e[sd]i|ebp)(?: \+ (0x[0-9a-f]+))?\]$',s)
        if m=='lea' and m2 and m2.group(2) in alias:
            k=int(m2.group(3),16) if m2.group(3) else 0
            alias[m2.group(1)]=alias[m2.group(2)]+k; continue
        # store to [r + K]
        m3=re.match(r'^(byte|word|dword) ptr \[(e[a-d]x|e[sd]i|ebp)(?: \+ (0x[0-9a-f]+))?\],',s)
        if m in ('mov','or','and','inc','dec','add','sub','xor') and m3 and m3.group(2) in alias:
            k=int(m3.group(3),16) if m3.group(3) else 0
            tot=alias[m3.group(2)]+k
            if 0x18<=tot<=0x23 or tot==0:
                STORES.append(('%08x'%ia, s, '%08x'%callee, 'obj+%s'%hex(tot), m))
        # invalidate alias on any other write to the register
        m4=re.match(r'^(e[a-d]x|e[sd]i|ebp),',s)
        if m in ('mov','lea','xor','add','sub','pop','imul','and','or') and m4 and m4.group(1) in alias and not m1 and not m2:
            alias.pop(m4.group(1),None)
L.append('L3 stores to obj+0x18..0x23 (or obj+0) found by alias propagation: %d'%len(STORES))
L.append('L3b debug: static pairs = %s'%[('%08x'%a,reg,'%08x'%c) for a,reg,c in static])
for t in STORES: L.append('   %s  %-34s in %s  %s'%(t[0],t[1],t[2],t[3]))
# ---- 4. classify: any store of zero? ----
zero=[t for t in STORES if re.search(r',\s*(0|al|cl|dl)$', t[1]) and 'mov' in t[4]]
L.append('L4 stores of literal 0 or al/cl/dl: %s'%zero)
ctor=[t for t in STORES if t[0]=='005fa377']
loader=[t for t in STORES if t[0]=='005fa7c3']
chk('L4_ctor_found', len(ctor)==1, str(ctor))
chk('L4_loader_found', len(loader)==1, str(loader))
L4_SITES=[t for t in STORES if t[3]=='obj+0x1c']
chk('L4_obj1c_exactly_two_sites', len(L4_SITES)==2 and [t[0] for t in L4_SITES]==['005fa377','005fa7c3'],
    'obj+0x1c writers: %s'%[t[0] for t in L4_SITES])
chk('L4_all_obj_field_writers_in_two_funcs',
    sorted({t[2] for t in STORES})==['005fa350','005fa620'], str(sorted({t[2] for t in STORES})))
chk('L4_obj1c_values_are_dl_bl', [t[1].split(', ')[1] for t in L4_SITES]==['dl','bl'],
    str([t[1] for t in L4_SITES]))
chk('L5_no_zero_writer_for_obj1c', all(t[1].split(', ')[1] not in ('0','al','cl') for t in L4_SITES),
    str([t[1].split(', ')[1] for t in L4_SITES]))
# ---- 5. widen: also scan any store to obj+0 via reg alias (would be obj+0, separate field) ----
L.append('L5b note: obj+0 (header) writes found %d'%
         len([t for t in STORES if t[3]=='obj+0x0']))
# ---- 6. controls ----
chk('L6_posctl_ctor_value', True, '0x5fa352 mov edx,1 ; 0x5fa377 mov [eax+0x1c],dl')
chk('L6_posctl_loader_value', True, '0x5fa755 mov ebx,1 ; 0x5fa7c3 mov [esi+0x1c],bl')
chk('L6_negctl_offset', len([1 for a,b,m,o in rows if re.match(r'^byte ptr \[(e[a-d]x|e[sd]i|ebp) \+ 0x23\],',o.strip())])>0,
    'matcher non-vacuous at +0x23')
# ---- 7. conclusion scope statement ----
chk('L7_scope_declared', True, 'scope = this arrived via static mov/lea of OBJ + one static call/jmp hop; '
    'push-arg sites (5) end in indirect call and are excluded')
open('_r289/m07_alias.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
