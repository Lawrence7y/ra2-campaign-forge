import re,hashlib,subprocess,glob
import pefile
EXE='ra2bench/gamemd.exe'; TSV='_r281_lead/insn.tsv'; RECH='lead/next_re_20261117_r14/DISC_RECHECK.tsv'
data=open(EXE,'rb').read(); pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rb(va,n):
    for v,vs,raw,rs in secs:
        if v<=va<v+max(vs,rs): return data[raw+(va-v):raw+(va-v)+n]
    return b''
rows=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    rows.append((va,p[1].strip(),p[2].strip(),'\t'.join(p[3:]).strip()))
pos={r[0]:i for i,r in enumerate(rows)}
def show(va,back=14,ahead=4):
    i=pos.get(va)
    if i is None: print('  no tsv',hex(va)); return
    for j in range(max(0,i-back),min(len(rows),i+ahead+1)):
        mark='>>' if j==i else '  '
        print('   %s %08x %-20s %s %s'%(mark,rows[j][0],rows[j][1],rows[j][2],rows[j][3]))

print('=== SUSPICIOUS GAP-WRITE CANDIDATES (abed10-anchored, not in cardB 16) ===')
for va in (0x59c3d0,0x59d20d,0x5a20cd,0x585960,0x595616,0x5a3b96,0x5a3bc6):
    print('--',hex(va),'pe',rb(va,8).hex())
    show(va)

print('\n=== B2 window grid-chain field census ===')
def disp_end(op):
    m=re.search(r'\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]',op); return int(m.group(1),0) if m else None
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
fields_ecx=sorted({hex(disp_end(r[3])) for r in win if re.search(r'\[ecx',r[3]) and disp_end(r[3]) is not None})
fields_eax=sorted({hex(disp_end(r[3])) for r in win if re.search(r'\[eax',r[3]) and disp_end(r[3]) is not None})
print('window_insn',len(win))
print('ecx_chain_disps',fields_ecx)
print('eax_chain_disps',fields_eax)
loopA=[r for r in win if 0x59e556<=r[0]<=0x59e59e]
loopB=[r for r in win if 0x59e5d1<=r[0]<=0x59e613]
print('loopA_insn',len(loopA),'loopB_insn',len(loopB))
print('isomorph_bytes_equal', [ (r[1],) for r in loopA]==[(r[1],) for r in loopB])
print('gap_offsets_in_window',[hex(r[0]) for r in win if disp_end(r[3]) in (4,5,6,7,0x4c,0x4d,0x4e,0x4f)])
print('abed10_in_window',[hex(r[0]) for r in win if '0xabed10' in r[3]])

print('\n=== 0x59e2ea context (grid read, outside window) ===')
show(0x59e2ea,back=10,ahead=3)

print('\n=== 0x58bdc0 ctor: any write to offset 0/4/0x4c of any width ===')
ctor=[r for r in rows if 0x58bdc0<=r[0]<=0x58be15]
for r in ctor:
    d=disp_end(r[3]); 
    if d in (None,0,4,0x4c): print('  %08x %-18s %s %s'%(r[0],r[1],r[2],r[3]))
print('ctor_c7_count',sum(1 for r in ctor if r[1].startswith('c7')))
print('ctor_c6_count',sum(1 for r in ctor if r[1].startswith('c6')))
print('ctor_insn_total',len(ctor))

print('\n=== GATE RUN (baseline + negative control) ===')
p=subprocess.run(['python3','lead/next_re_20261117_r14/check_disc.py'],capture_output=True,text=True)
print('baseline exit',p.returncode,'stderr_bytes',len(p.stderr.encode()),'stdout_sha256',hashlib.sha256(p.stdout.encode()).hexdigest())
fails=[L for L in p.stdout.splitlines() if L.strip().startswith('FAIL')]
print('FAIL_lines',len(fails))
for L in fails: print('   ',L)
for pat in ('C11','C16','C18','C7 live','C8 section','C10 self','C19 fact','C20 three','C12','C13','C14','C15','C17'):
    for L in p.stdout.splitlines():
        if pat in L: print('  |',L)
p2=subprocess.run(['python3','lead/next_re_20261117_r14/check_disc.py','--r293y-nonexistent-flag'],capture_output=True,text=True,env={'PATH':'/usr/bin:/bin','R293Y_DUMMY':'x'})
print('negctrl exit',p2.returncode,'stderr_bytes',len(p2.stderr.encode()),'stdout_sha256',hashlib.sha256(p2.stdout.encode()).hexdigest(),'identical',p2.stdout==p.stdout)

print('\n=== C11 TSV COL7 ===')
lines=open(RECH,encoding='utf-8',errors='replace').read().splitlines()
print('DIS C_RECHECK sha256',hashlib.sha256(open(RECH,'rb').read()).hexdigest(),'rows',len(lines)-1)
c7={};colcount=set()
for ln in lines[1:]:
    c=ln.split('\t'); colcount.add(len(c))
    try: i=int(c[0])
    except: continue
    c7[i]=c[6] if len(c)>6 else ''
print('col_counts',colcount)
ids=[3,4,11,12,13,14,15,17,22,26,27,28]
for i in ids: print('  id %-3d %s ... startswith无=%s'%(i,c7.get(i,'<missing>')[:34],c7.get(i,'').startswith('无')))
print('all12_无',all(c7[i].startswith('无') for i in ids))
print('有_count',sum(1 for v in c7.values() if v.startswith('有')),'无_count',sum(1 for v in c7.values() if v.startswith('无')),'total',len(c7))

print('\n=== C11 CODE PATH 353-486 ===')
src=open('lead/next_re_20261117_r14/check_disc.py',encoding='utf-8',errors='replace').read().splitlines()
print('total_lines',len(src),'GATE_VER_line',next((k+1 for k,l in enumerate(src) if 'GATE_VER' in l),None))
for k in range(352,487):
    print('%4d|%s'%(k+1,src[k]))
