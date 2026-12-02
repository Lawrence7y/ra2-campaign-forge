import re
TSV='_r281_lead/insn.tsv'
REG=['eax','ebx','ecx','edx','esi','edi','ebp','esp']
GRID='0xabed10'
tag={r:'?' for r in REG}
GAP={4,5,6,7,76,77,78,79}
def esc(s): return re.escape(s)
lines=0; writes=[]; gridptr_loads=[]; gap_any=0
pending_call=None
callret={}
out=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    hb=p[1].strip(); mn=p[2].strip(); ops='\t'.join(p[3:]).strip()
    lines+=1
    # snapshot pre
    pre=dict(tag)
    # propagate call return: call 0x7c8e17 -> eax 'heap'; call 0x58c2c0 -> eax 'slot'
    if mn.startswith('call'):
        if ops.startswith('0x7c8e17'): tag['eax']='heap'
        elif ops.startswith('0x58c2c0'): tag['eax']='slot'
        else: tag['eax']='?'; tag['edx']='?'; tag['ecx']='?'
        tag['eax']=tag['eax']
        continue
    # memory read into reg -> unknown, except [0xabed10] -> grid
    m=re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i|ebp|esp),\s*(.+)$',ops)
    if mn in ('mov','movzx','movsx','movsxd','lea') and m:
        d=m.group(1); s=m.group(2)
        if mn=='lea':
            if GRID in s: tag[d]='grid'
            elif re.search(r'e[a-d]x\s*\+\s*e[a-d]x\*4',s): tag[d]='idx5'
            else: tag[d]='?'  # can't reason
            continue
        if s.strip()=='dword ptr [0xabed10]': tag[d]='grid'; gridptr_loads.append(va)
        elif 'ptr [' in s and GRID in s: tag[d]='grid'
        elif re.search(r'ecx\s*\+\s*ecx\*4|eax\s*\+\s*eax\*4',s): tag[d]='idx5'
        else: tag[d]='?'
        continue
    if mn=='shl':
        m2=re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i),\s*4$',ops)
        if m2: tag[m2.group(1)]='scaled4'
        continue
    if mn=='add':
        m2=re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i|ebp),\s*(e[a-d]x|e[b-d]i|e[sd]i|ebp)$',ops)
        if m2:
            d,s=m2.group(1),m2.group(2)
            ts=tag.get(s,'?'); td=tag.get(d,'?')
            if ts=='grid' and td in ('scaled4','idx5'): tag[d]='slot'
            elif td=='grid' and ts in ('scaled4','idx5'): tag[d]='slot'
            elif td=='slot' or ts=='slot': tag[d]='slot'
            else: tag[d]='?'
            continue
        tag[re.match(r'^([a-z]+)',ops).group(1)]='?' if re.match(r'^([a-z]+)',ops) else '?'
        continue
    # destination writes
    if ',' in ops:
        dest=ops.split(',',1)[0]
        mm=re.match(r'^(byte|word|dword|qword|tbyte)?\s*ptr\s*\[(.*)\]$',dest.strip())
        if mm:
            inner=mm.group(2)
            ds=re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)',inner)
            disp=int(ds[-1],0) if ds else 0
            if disp in GAP:
                gap_any+=1
                regs=re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b',inner)
                gridregs=[r for r in regs if pre.get(r) in ('grid','slot')]
                if gridregs:
                    writes.append((va,hb,mn,ops,regs,[(r,pre[r]) for r in regs]))
            continue
        # reg dest
        d=re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i|ebp)$',dest.strip())
        if d: tag[d.group(1)]='?'
print('tsv_lines',lines)
print('gridptr_load_sites',len(gridptr_loads))
print('gap_disp_mem_dests_total(all widths, non-esp only counted here)',gap_any)
print('GAP WRITES WITH grid/slot-TAGGED BASE:',len(writes))
for w in writes[:25]:
    print('  %08x %-18s %s %s   regtags=%s'%(w[0],w[1],w[2],w[3],w[5]))
if not writes: print('  NONE')
