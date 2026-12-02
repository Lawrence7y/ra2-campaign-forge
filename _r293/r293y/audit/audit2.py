import re,hashlib,subprocess,os
import pefile
EXE='ra2bench/gamemd.exe'; TSV='_r281_lead/insn.tsv'; RECH='lead/next_re_20261117_r14/DISC_RECHECK.tsv'
data=open(EXE,'rb').read()
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def rb(va,n):
    for v,vs,raw,rs,name in secs:
        if v<=va<v+max(vs,rs): return data[raw+(va-v):raw+(va-v)+n]
    return b''
print('=== FIXED BYTE CONTROLS (pe raw prefix vs TSV) ===')
checks=[(0x59e2ea,'8b4c1138'),(0x58bdef,'894838'),(0x58be0e,'c6404a01'),(0x5f1966,'8b4e38'),
        (0x58bdc0,'8bc1'),(0x7c8e17,'6a01'),(0x578ea7,'e8142f0100'),(0x57a109,'e8b21c0100'),
        (0x5856ff,'e8bc660000'),(0x585d4e,'e86d600000'),(0x58bdf5,'c74040ffffffff'),
        (0x58bdc4,'894808'),(0x58be15,'c3'),(0x58bdff,'884845'),(0x58be12,'88484b')]
tsvmap={}
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if not p or len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    tsvmap[va]=p[1].strip()
pc=fc=0
for va,exp in checks:
    b=rb(va,len(exp)//2).hex()
    t=tsvmap.get(va)
    ok=(b==exp and t==exp)
    print(hex(va),'exp',exp,'pe',b,'tsv',t,'PASS' if ok else 'FAIL')
    pc+=ok; fc+=(not ok)
print('BYTE_CONTROL pass',pc,'fail',fc)

print('\n=== FUNCTION BOUNDARY / INSN COUNT CONVENTION ===')
for lo,hi,label in [(0x578e5b,0x579009,'578ea7'),(0x57a0b9,0x57a310,'57a109'),
                    (0x5856ae,0x585921,'5856ff'),(0x585cf9,0x585eda,'585d4e')]:
    print(label,'insn_at_end',hex(hi),tsvmap.get(hi),'insn_at_end-1 first byte',rb(hi,8).hex())

print('\n=== CTOR OBJECT == GRID ARRAY? allocation size and store to [0xabed10] ===')
for lo,hi,alloc,store in [(0x578e5b,0x579009,0x578e8b,0x578eb2),(0x57a0b9,0x57a310,0x57a0f1,0x57a114),
                          (0x5856ae,0x585921,0x5856e3,0x58570a),(0x585cf9,0x585eda,0x585d32,0x585d5d)]:
    print(hex(lo),'alloc@',hex(alloc),'store_base_ptr@',hex(store),rb(store,7).hex())

print('\n=== GAP WRITES WITH abed10 / 58c2c0 IN UPSTREAM 40 (decisive for B1) ===')
GAP={4,5,6,7,0x4c,0x4d,0x4e,0x4f}
def disp_end(op):
    m=re.search(r'\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]\s*$',op); return int(m.group(1),0) if m else None
def first_operand(ops):
    d=0;o=''
    for ch in ops:
        if ch=='[':d+=1
        elif ch==']':d-=1
        if ch==',' and d==0:break
        o+=ch
    return o.strip()
rows=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    rows.append((va,p[1].strip(),p[2].strip(),'\t'.join(p[3:]).strip()))
print('rows_loaded',len(rows))
idx_abed=[i for i,r in enumerate(rows) if '0xabed10' in r[3]]
idx_grid=[i for i,r in enumerate(rows) if r[2].startswith('call') and '0x58c2c0' in r[3]]
print('abed10_sites',len(idx_abed),'grid_call_sites',len(idx_grid))
hits=[]
for i in idx_abed+idx_grid:
    for j in range(i,min(i+41,len(rows))):
        va,hb,mn,ops=rows[j]
        d=first_operand(ops)
        if '[' in d and disp_end(d) in GAP and mn.startswith('mov'):
            hits.append((rows[i][0],va,hb,mn,ops))
print('gap_writes_within_40_of_abed10_or_grid_call',len(hits))
for h in hits[:20]: print('  anchor',hex(h[0]),'->',hex(h[1]),h[2],h[3],h[4])
if not hits: print('  NONE -> no statically attributable gap write to grid slot')

print('\n=== WRITES VIA 0x58c2c0 RETURN (next 4 insn) ===')
for i in idx_grid:
    va=rows[i][0]
    nxt=[(hex(rows[j][0]),rows[j][3]) for j in range(i+1,min(i+4,len(rows)))]
    print(hex(va),nxt)

print('\n=== B2 WINDOW: grid-slot chain fields only ===')
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
print('window_insn',len(win))
gridfields=sorted({hex(disp_end(first_operand(r[3]))) for r in win if '[ecx' in r[3] or '[eax' in r[3]})
print('all disp seen in window (ecx/eax operands):',gridfields)

print('\n=== GATE: run check_disc.py ===')
p=subprocess.run(['python3','lead/next_re_20261117_r14/check_disc.py'],capture_output=True,text=True)
print('exit_code',p.returncode)
print('stderr_bytes',len(p.stderr.encode()))
print('stdout_sha256',hashlib.sha256(p.stdout.encode()).hexdigest())
out=p.stdout
print('--- FAIL lines ---')
for L in out.splitlines():
    if 'FAIL' in L: print(' ',L)
print('--- C11 / C16 / C18 lines ---')
for L in out.splitlines():
    if re.search(r'C11|C16|C18|C7 live|C8 section|C10 self|C19|C20|exit',L): print(' ',L)
print('fail_count_measured',sum(1 for L in out.splitlines() if L.strip().startswith('FAIL')))

print('\n=== C11 COL7 AUDIT (DISC_RECHECK.tsv) ===')
print('sha256_rech',hashlib.sha256(open(RECH,'rb').read()).hexdigest())
lines=open(RECH,encoding='utf-8',errors='replace').read().splitlines()
print('total_data_rows',len(lines)-1,'header',lines[0][:160])
ids=[3,4,11,12,13,14,15,17,22,26,27,28]
c7={}
for ln in lines[1:]:
    c=ln.split('\t')
    try: i=int(c[0])
    except: continue
    c7[i]=c[6] if len(c)>6 else '<no7>'
for i in ids:
    v=c7.get(i,'<missing>')
    print(' id',i,'col7_prefix',repr(v[:26]),'starts_with_wu',v.startswith('无'))
print('all12_start_with_wu',all(c7.get(i,'').startswith('无') for i in ids))
allids=sorted(c7)
print('col7_有_count',sum(1 for i in allids if c7[i].startswith('有')),'col7_无_count',sum(1 for i in allids if c7[i].startswith('无')),'other',sum(1 for i in allids if not (c7[i].startswith('有') or c7[i].startswith('无'))))
print('rows_total',len(allids))

print('\n=== C11 CODE 353-486 (line-numbered) ===')
src=open('lead/next_re_20261117_r14/check_disc.py',encoding='utf-8',errors='replace').read().splitlines()
for k in range(352,487):
    print('%4d %s'%(k+1,src[k]))

print('\n=== R137 5 FAIL TEXT SEARCH (targeted, known dirs only) ===')
import glob
pats=glob.glob('_r293/**/R137*.md',recursive=True)+glob.glob('lead/next_re_20261117_r14/R137*/*.md')
print('r137_files',pats)
for f in pats:
    t=open(f,encoding='utf-8',errors='replace').read()
    print(f,'has_5FAIL', '5 FAIL' in t, 'has_12never','永不 FAIL' in t, 'bytes',len(t))
for f in glob.glob('lead/next_re_20261117_r14/COMPACT_STATE.md'):
    t=open(f,encoding='utf-8',errors='replace').read()
    print(f,'bytes',len(t),'has_exit0','exit 0' in t,'has_C16b','C16b' in t,'has_5FAIL','5 FAIL' in t)
