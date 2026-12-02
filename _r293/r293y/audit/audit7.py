import re,glob,hashlib,subprocess
TSV='_r281_lead/insn.tsv'; RECH='lead/next_re_20261117_r14/DISC_RECHECK.tsv'
rows=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    rows.append((va,p[1].strip(),p[2].strip(),'\t'.join(p[3:]).strip()))
pos={r[0]:i for i,r in enumerate(rows)}
GAP={4,5,6,7,76,77,78,79}
REG=['eax','ebx','ecx','edx','esi','edi','ebp','esp']

print('=== 1. tagger non-vacuity: how often do grid/slot tags occur? ===')
tag={'eax':'?','ebx':'?','ecx':'?','edx':'?','esi':'?','edi':'?','ebp':'?','esp':'?'}
cnt={'grid':0,'slot':0,'idx5':0,'scaled4':0}
gapw=0; slotgap=0
for va,hb,mn,ops in rows:
    pre=dict(tag)
    if mn.startswith('call'):
        if ops.startswith('0x7c8e17'): tag['eax']='heap'
        elif ops.startswith('0x58c2c0'): tag['eax']='slot'; cnt['slot']+=1
        else: tag['eax']=tag['edx']=tag['ecx']='?'
        continue
    if ',' in ops:
        dest=ops.split(',',1)[0].strip()
        mm=re.match(r'^(byte|word|dword|qword)?\s*ptr\s*\[(.*)\]$',dest)
        if mm:
            inner=mm.group(2); ds=re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)',inner)
            disp=int(ds[-1],0) if ds else 0
            if disp in GAP:
                gapw+=1
                regs=re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b',inner)
                if any(pre.get(r) in ('grid','slot') for r in regs): slotgap+=1
            continue
    m=re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i|ebp|esp),\s*(.+)$',ops)
    if mn=='mov' and m:
        d,s=m.group(1),m.group(2)
        if 'dword ptr [0xabed10]' in s: tag[d]='grid'; cnt['grid']+=1
        elif re.search(r'(ecx|eax)\s*\+\s*(ecx|eax)\*4',s): tag[d]='idx5'; cnt['idx5']+=1
        else: tag[d]='?'
        continue
    if mn=='lea' and m:
        d,s=m.group(1),m.group(2)
        if '0xabed10' in s: tag[d]='grid'; cnt['grid']+=1
        elif re.search(r'(e[a-d]x)\s*\+\s*(e[a-d]x)\*4',s): tag[d]='idx5'; cnt['idx5']+=1
        else: tag[d]='?'
        continue
    if mn=='shl' and m and m.group(2).strip()=='4':
        tag[m.group(1)]='scaled4'; cnt['scaled4']+=1; continue
    if mn=='add' and m and re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i|ebp)$',m.group(2).strip()):
        d,s=m.group(1),m.group(2).strip()
        if {tag.get(d),tag.get(s)}&{'slot'} or (tag.get(s)=='grid' and tag.get(d)=='scaled4') or (tag.get(d)=='grid' and tag.get(s)=='scaled4'):
            tag[d]='slot'; cnt['slot']+=1
        else: tag[d]='?'
        continue
    if ',' in ops:
        d=ops.split(',',1)[0].strip()
        if re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i|ebp)$',d): tag[d]='?'
print('tag_events',cnt)
print('gap_disp_writes_total',gapw,'grid_or_slot_base',slotgap)

print('\n=== 2. window field-access record count (cardB claims 29) ===')
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
def isfield(op):
    m=re.search(r'\[(e[a-d]x|e[b-d]i|e[sd]i)\s*(?:\+\s*e[a-d]x(?:\*\d)?)?\s*\+\s*(0x[0-9a-f]+|\d+)\]',op)
    return bool(m)
fa=[(hex(r[0]),r[3]) for r in win if isfield(r[3])]
print('window_total_insn',len(win),'field_access_records',len(fa))
for x in fa: print('  ',x[0],x[1])

print('\n=== 3. claims-有 ids vs C11_FROZEN ids ===')
lines=open(RECH,encoding='utf-8',errors='replace').read().splitlines()
have=[];none=[]
for ln in lines[1:]:
    c=ln.split('\t')
    if len(c)<7: continue
    try: i=int(c[0])
    except: continue
    (have if c[6].strip().startswith('有') else none).append(i)
print('col7_有_ids',sorted(have))
print('col7_无_ids',sorted(none))
fz=[1,2,5,6,7,8,9,10,18,20,24,25]
print('frozen_pinned',fz,'equal',sorted(have)==sorted(fz))

print('\n=== 4. neg control 0x5f1966 upstream20 ===')
i=pos[0x5f1966]
for j in range(i-20,i+2):
    print('  %s %08x %-18s %s %s'%('>>' if j==i else '  ',rows[j][0],rows[j][1],rows[j][2],rows[j][3]))
print('abed10_in_upstream20',any('0xabed10' in rows[j][3] for j in range(i-20,i+1)))

print('\n=== 5. ctor this identity: stride 0x50 loop over heap array stored to [0xabed10] ===')
for lo,hi in ((0x578e5b,0x579009),(0x57a0b9,0x57a310),(0x5856ae,0x585921),(0x585cf9,0x585eda)):
    seg=[r for r in rows if lo<=r[0]<=hi]
    loop=[r for r in seg if re.match(r'^0x50$',(re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)',r[3]) or [''])[-1] if re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)',r[3]) else '') ]
    alloc_sz=[(hex(r[0]),r[3]) for r in seg if '0x7c8e17' in r[3]]
    print('func %08x alloc_callsites %s stride0x50_writes %s'%(lo,alloc_sz,[(hex(r[0]),r[3]) for r in loop]))
print('alloc-size chain 0x578e7b..0x578e8b:',[(hex(r[0]),r[2],r[3]) for r in rows[pos[0x578e7b]:pos[0x578e8b]+1]])

print('\n=== 6. R137 files (bounded search) ===')
cands=[]
for pat in ('lead/next_re_20261117_r14/R137*','lead/next_re_20261117_r14/*R137*','_r293/*R137*','_r293/r293y/*R137*'):
    cands+=glob.glob(pat)
print('found',cands)
for f in cands:
    if f.endswith(('.md','.txt')):
        t=open(f,encoding='utf-8',errors='replace').read()
        print(' ',f,len(t),'5FAIL' in t.replace('5 FAIL','5FAIL') ,'5 FAIL' in t,'永不 FAIL' in t)

print('\n=== 7. insn-count convention check (cardA: 137/183/198/156) ===')
for name,lo,hi in (('578e5b',0x578e5b,0x579009),('57a0b9',0x57a0b9,0x57a310),('5856ae',0x5856ae,0x585921),('585cf9',0x585cf9,0x585eda)):
    a=sum(1 for r in rows if lo<=r[0]<hi)
    b=sum(1 for r in rows if lo<=r[0]<=hi)
    print(name,'half-open',a,'inclusive',b)
