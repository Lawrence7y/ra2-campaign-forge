import re,glob,hashlib,struct
import pefile
EXE='ra2bench/gamemd.exe'; TSV='_r281_lead/insn.tsv'
data=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rb(va,n):
    for nm,v,vs,raw,rs in secs:
        if v<=va<v+max(vs,rs): return data[raw+(va-v):raw+(va-v)+n]
    return b''
rows=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    rows.append((va,p[1].strip(),p[2].strip(),'\t'.join(p[3:]).strip()))

GAP={4,5,6,7,76,77,78,79}
def dtok(op):
    m=re.search(r'\+\s*(0x[0-9a-fA-F]+|\d+)\s*(?:\]|\+\s*[a-z]{2,3}\s*\]|$)',op)
    return int(m.group(1),0) if m else None
def lastdisp(op):
    ds=re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)',op)
    return int(ds[-1],0) if ds else None

print('=== HOLES IN CARD-B METHOD: indexed and computed-pointer gap writes ===')
# 1) indexed two-register forms ending in gap disp: [r1 + r2 + 4] / [r1 + r2*4 + 4] / [edx + eax + 0x4c]
idx=[]
for va,hb,mn,ops in rows:
    if ',' not in ops: continue
    dest=ops.split(',')[0]
    if '[' not in dest: continue
    if len(re.findall(r'\b(?:e[a-d]x|e[b-d]i|e[b-d]p|e[sd]i|esp|eax|ebx|ecx|edx|esi|edi|ebp)\b',dest))>=2:
        d=lastdisp(dest)
        if d in GAP: idx.append((va,hb,mn,ops))
print('indexed_gap_writes_total',len(idx))
for x in idx[:15]: print('   %08x %-16s %s %s'%(x[0],x[1],x[2],x[3]))

# 2) computed pointer: lea rX,[ ... + gap_disp ] then mov [rX],v within next 6 insns
comp=[]
for i,(va,hb,mn,ops) in enumerate(rows):
    if not (mn.startswith('lea') and ',' in ops): continue
    dest=ops.split(',')[0].strip(); src=ops.split(',',1)[1]
    if '[' not in src: continue
    d=lastdisp(src)
    if d not in GAP: continue
    if not re.match(r'^(e[a-d]x|e[b-d]i|e[sd]i)$',dest): continue
    nxt=rows[i+1:i+7]
    for v2,h2,m2,o2 in nxt:
        if m2.startswith('mov') and o2.startswith(dest) and '[' not in o2.split(',')[0]:
            dest2=o2.split(',')[0]
            if dest2.strip()=='dword ptr [%s]'%dest or dest2.strip()=='byte ptr [%s]'%dest or dest2.strip()=='word ptr [%s]'%dest:
                comp.append((va,ops,v2,h2,m2,o2)); break
print('computed_ptr_gap_writes_total',len(comp))
for c in comp[:20]: print('   lea %08x %-28s -> mov %08x %-16s %s %s'%(c[0],c[1],c[2],c[3],c[4],c[5]))

# 3) add/sub register then store: add rX,4 ; mov [rX]
addgap=[]
for i,(va,hb,mn,ops) in enumerate(rows):
    if mn not in ('add','sub','inc'): continue
    if mn=='inc': continue
    if not re.search(r'^(e[a-d]x|e[b-d]i|e[sd]i),\s*(0x)?[0-9a-fA-F]+$',ops): continue
    reg=ops.split(',')[0].strip(); imm=int(ops.split(',')[1].strip(),0)
    eff=imm if mn=='add' else -imm
    for v2,h2,m2,o2 in rows[i+1:i+5]:
        if m2.startswith('mov') and ('dword ptr [%s]'%reg) in o2:
            if eff in GAP: addgap.append((va,ops,v2,o2))
print('reg_add_then_store_gap_total',len(addgap),addgap[:8])

print('\n=== DATA REFERENCES TO 0x58bdc0 / 0x58c2c0 IN FILE (vtable/address-taken) ===')
for tgt,name in ((0x58bdc0,'58bdc0'),(0x58c2c0,'58c2c0'),(0x58be15,'58be15')):
    pat=struct.pack('<I',tgt); pos=[]; s=0
    while True:
        k=data.find(pat,s)
        if k<0: break
        pos.append(k); s=k+1
    hits=[]
    for off in pos:
        for nm,v,vs,raw,rs in secs:
            if raw<=off<raw+rs:
                hits.append((nm,hex(v+off-raw)))
    print(name,'raw_hits',len(pos),hits[:12])

print('\n=== CONTEXT: 3 truncated abed10-anchored gap candidates ===')
pos={r[0]:i for i,r in enumerate(rows)}
for va in (0x59c3d0,0x59d20d,0x5a20cd):
    i=pos[va]; print('--',hex(va),rb(va,8).hex())
    for j in range(max(0,i-16),i+3):
        print('   %s %08x %-18s %s %s'%('>>' if j==i else '  ',rows[j][0],rows[j][1],rows[j][2],rows[j][3]))

print('\n=== LOOP A/B CORE ISOMORPH (bytes only) ===')
A=[r for r in rows if 0x59e556<=r[0]<=0x59e59a]
B=[r for r in rows if 0x59e5d1<=r[0]<=0x59e615]
print('A_n',len(A),'B_n',len(B))
print('A_bytes',[r[1] for r in A])
print('B_bytes',[r[1] for r in B])
print('byte_seq_equal',[r[1] for r in A]==[r[1] for r in B])
print('A_mn_op',[r[2]+' '+r[3] for r in A])
print('B_mn_op',[r[2]+' '+r[3] for r in B])

print('\n=== R137 FILES + 5 FAIL TEXT ===')
cands=glob.glob('_r293/**/*R137*',recursive=True)+glob.glob('lead/next_re_20261117_r14/*R137*')+glob.glob('lead/next_re_20261117_r14/R137*/*')
seen=set()
for f in cands:
    if f in seen: continue
    seen.add(f)
    if not f.endswith(('.md','.txt','.json')): 
        print(' ',f,'(not text)'); continue
    t=open(f,encoding='utf-8',errors='replace').read()
    print(' ',f,'bytes',len(t),'has5FAIL',('5 FAIL' in t),'has12never',('永不 FAIL' in t))
print('compact_state:')
for f in glob.glob('lead/next_re_20261117_r14/COMPACT_STATE.md'):
    t=open(f,encoding='utf-8',errors='replace').read()
    print(' ',f,'bytes',len(t),'has_exit0',('exit 0' in t),'has_C16b',('C16b' in t),'has5FAIL',('5 FAIL' in t))
