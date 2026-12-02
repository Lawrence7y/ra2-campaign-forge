import re
TSV='_r281_lead/insn.tsv'
rows=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    rows.append((va,p[1].strip(),p[2].strip(),'\t'.join(p[3:]).strip()))
GAP={4,5,6,7,76,77,78,79}
REG=r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'
def lastdisp(op):
    ds=re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)',op)
    return int(ds[-1],0) if ds else None
def memregs(op):
    m=re.search(r'\[([^\]]*)\]',op)
    if not m: return []
    return re.findall(REG,m.group(1))

print('=== DECISIVE: any gap write whose BASE register is the grid pointer or a grid slot base ===')
# grid pointer reg = reg assigned from [0xabed10]; slot base reg = reg holding idx*0x50 + gridptr
hits=[]
for i,(va,hb,mn,ops) in enumerate(rows):
    if ',' not in ops or '[' not in ops.split(',')[0]: continue
    dest=ops.split(',')[0]
    d=lastdisp(dest)
    if d not in GAP: continue
    regs=memregs(dest)
    if not regs: continue
    # look back 60
    back=rows[max(0,i-60):i]
    reasons=[]
    for r in regs:
        for v2,h2,m2,o2 in back:
            if m2.startswith('mov') and o2.strip().startswith(r+',') and '0xabed10' in o2:
                reasons.append('%s<-[0xabed10]@%08x'%(r,v2))
            if m2.startswith(('lea','add')) and o2.strip().startswith(r+','):
                src=o2.split(',',1)[1]
                if re.search(r'e[a-d]x\s*\+\s*e[a-d]x\*4',src) or re.search(r'[a-z]{2,3}\*4',src):
                    reasons.append('%s<-scale(%s)@%08x'%(r,src.strip(),v2))
            if m2.startswith('shl') and o2.strip().startswith(r+','):
                reasons.append('%s<<4@%08x'%(r,v2))
    if reasons:
        hits.append((va,hb,mn,ops,reasons))
print('gap_writes_with_grid_pointer_in_base_operand',len(hits))
for va,hb,mn,ops,rs in hits[:30]:
    print('  %08x %-18s %s %s'%(va,hb,mn,ops))
    print('      reasons',rs[:4])
    for j in range(max(0,[r[0] for r in rows].index(va)-8),[r[0] for r in rows].index(va)+1):
        print('        %08x %-16s %s %s'%(rows[j][0],rows[j][1],rows[j][2],rows[j][3]))
if not hits: print('  NONE -> every +4/+0x4c write has a non-grid base operand')

print('\n=== ctor call site object identity: is ctor target the grid slot base + i*0x50? ===')
for lo,hi in ((0x578e5b,0x579009),(0x57a0b9,0x57a310),(0x5856ae,0x585921),(0x585cf9,0x585eda)):
    seg=[r for r in rows if lo<=r[0]<=hi]
    print('-- func %08x'%lo)
    for j,r in enumerate(seg):
        if r[2].startswith('call') and ('0x58bdc0' in r[3] or '0x7c8e17' in r[3] or '0x58c2c0' in r[3]):
            print('   call@%08x %s %s'%(r[0],r[2],r[3]))
            for k in range(max(0,j-3),min(len(seg),j+2)):
                print('      %s %08x %-16s %s %s'%('>' if k==j else ' ',seg[k][0],seg[k][1],seg[k][2],seg[k][3]))
