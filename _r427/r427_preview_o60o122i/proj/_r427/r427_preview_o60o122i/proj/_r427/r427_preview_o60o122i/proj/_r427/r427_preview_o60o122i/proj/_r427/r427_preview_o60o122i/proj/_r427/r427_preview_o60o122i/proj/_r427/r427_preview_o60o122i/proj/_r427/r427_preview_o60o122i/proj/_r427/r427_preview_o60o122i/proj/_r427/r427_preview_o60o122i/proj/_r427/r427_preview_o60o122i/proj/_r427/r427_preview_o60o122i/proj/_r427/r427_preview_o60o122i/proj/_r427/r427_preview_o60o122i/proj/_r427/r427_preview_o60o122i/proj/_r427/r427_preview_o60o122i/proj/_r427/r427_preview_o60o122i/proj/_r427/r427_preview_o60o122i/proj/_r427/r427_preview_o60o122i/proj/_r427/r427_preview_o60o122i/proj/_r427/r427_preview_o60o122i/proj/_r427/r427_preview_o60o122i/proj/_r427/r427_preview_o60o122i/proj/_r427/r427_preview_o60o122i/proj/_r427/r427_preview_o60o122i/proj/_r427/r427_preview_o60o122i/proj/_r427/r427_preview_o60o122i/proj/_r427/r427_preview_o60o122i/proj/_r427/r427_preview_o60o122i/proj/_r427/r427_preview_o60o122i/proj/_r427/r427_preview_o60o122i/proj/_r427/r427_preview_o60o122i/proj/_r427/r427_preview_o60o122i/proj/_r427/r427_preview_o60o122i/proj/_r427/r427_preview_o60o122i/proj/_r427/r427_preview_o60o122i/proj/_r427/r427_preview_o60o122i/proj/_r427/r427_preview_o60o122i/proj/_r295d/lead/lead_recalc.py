#!/usr/bin/env python3
# R295D lead recalc - independent recomputation of all card A/B key claims
import hashlib, struct, re, sys

ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
EXE=ROOT+'/ra2bench/gamemd.exe'

insns=[]
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=4:
            try: a=int(p[0],16)
            except ValueError: continue
            insns.append((a,p[1],p[2],p[3]))
by_addr={x[0]:x for x in insns}
addrs=[x[0] for x in insns]

results=[]
def chk(tag, got, exp):
    ok=(got==exp)
    results.append((tag,'PASS' if ok else 'FAIL',str(got),str(exp)))

# ---- A: body windows ----
bodies=[(0x5c5a30,0x5c5a5e,0x5c5a77,0x7ee390),
        (0x477be0,0x477c0e,0x477c27,0x7e4db8),
        (0x5c5a80,0x5c5aae,0x5c5ac7,0x7ee3b0)]
for entry,fr,sr,vt in bodies:
    win=[x for x in insns if entry<=x[0]<=sr]
    chk(f'A_T1_count_{entry:x}',len(win),27)
    chk(f'A_T1_firstret_{entry:x}', any(x[0]==fr and x[2]=='ret' for x in win),True)
    chk(f'A_T1_secondret_{entry:x}',any(x[0]==sr and x[2]=='ret' for x in win),True)
    chk(f'A_T1_vt_{entry:x}', any(x[0] and f'0x{vt:x}' in x[3] for x in win),True)
    chain=[x for x in win if x[2] in ('shl','push','call','add','mov')]
    call_targets=[x[3] for x in win if x[2]=='call']
    chk(f'A_T4_call_{entry:x}',call_targets,['0x7c8e17'])
    jes=[(x[0],x[3]) for x in win if x[2]=='je']
    chk(f'A_T2_je_{entry:x}',len(jes),2)

# normalization: relative addr, mnemonic, operands with vt/call/je-target normalized
norms=[]
for entry,fr,sr,vt in bodies:
    win=[x for x in insns if entry<=x[0]<=sr]
    seq=[]
    for a,b,m,o in win:
        oo=o.replace(f'0x{vt:x}','VT').replace('0x7c8e17','CALL')
        oo=re.sub(r'0x[0-9a-f]+(?= logical)', '', oo) if False else oo
        # normalize in-body je target
        mm=re.match(r'0x([0-9a-f]+)$',oo)
        if m=='je' and mm:
            t=int(mm.group(1),16)
            if entry<=t<=sr: oo=f'RETREL{t-entry:x}'
        seq.append((a-entry,m,oo))
    norms.append(seq)
chk('A_T3_len_uniform',len({len(n) for n in norms}),1)
chk('A_T3_diffcount', sum(1 for i in range(27) if norms[0][i][1:]!=norms[1][i][1:] or norms[0][i][1:]!=norms[2][i][1:]),0)

# selftest controls from card A
for a in (0x5c5a48,0x477bf8,0x5c5a98):
    chk(f'A_CTRL_write_{a:x}', 'mov'==by_addr[a][2] and 'dword ptr [esi]' in by_addr[a][3],True)
for a in (0x5c5a30,0x477be0,0x5c5a80):
    chk(f'A_CTRL_read_{a:x}', by_addr[a][2]=='mov' and '[esp + 4]' in by_addr[a][3],True)
for a in (0x5c5a5e,0x477c0e,0x5c5aae):
    chk(f'A_CTRL_ret_{a:x}',by_addr[a][2]=='ret',True)
chk('A_CTRL_je_target', int(by_addr[0x5c5a4e][3],16),0x5c5a74)

# ---- PE byte verification body instructions ----
with open(EXE,'rb') as f: exe=f.read()
# parse PE sections manually
pe_off=struct.unpack_from('<I',exe,0x3c)[0]
assert exe[pe_off:pe_off+4]==b'PE\0\0'
coff=pe_off+4
nsec=struct.unpack_from('<H',exe,coff+2)[0]
opthdr=struct.unpack_from('<H',exe,coff+16)[0]
secbase=coff+20+opthdr
secs=[]
for i in range(nsec):
    o=secbase+40*i
    name=exe[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rs,rp=struct.unpack_from('<IIII',exe,o+8)
    secs.append((name,va,vs,rs,rp))
def rva_to_off(rva):
    for name,va,vs,rs,rp in secs:
        if va<=rva<va+max(vs,rs):
            return rp+(rva-va)
    return None
for entry,fr,sr,vt in bodies:
    win=[x for x in insns if entry<=x[0]<=sr]
    ok=0; tot=0; bad=[]
    for a,b,m,o in win:
        off=rva_to_off(a-0x400000)
        tot+=1
        if off is not None and off+len(b)//2<=len(exe):
            real=exe[off:off+len(b)//2].hex()
            if real==b.lower(): ok+=1
            else: bad.append((hex(a),b,real))
        else: bad.append((hex(a),b,'UNMAPPED'))
    chk(f'A_T5_PE_{entry:x}',(ok,tot),(27,27))

# ---- B: factory ----
fw=[x for x in insns if 0x5d82b0<=x[0]<=0x5d82e6]
chk('B_T1_count',len(fw),20)
chk('B_T1_push_344',[x[0] for x in fw if x[2]=='push' and x[3]=='0x344'],[0x5d82b0])
chk('B_T1_calls',[x[3] for x in fw if x[2]=='call'],['0x7c8e17','0x5c1470'])
def is_abs_write(o):
    m=re.match(r'dword ptr \[(0x[0-9a-f]+)\]',o)
    return m is not None
chk('B_T1_abs_writes',[x[0] for x in fw if x[2]=='mov' and is_abs_write(x[3])],[])

# register window
rw=[x for x in insns if 0x5d7ce0<=x[0]<=0x5d8200]
chk('B_T3_rw_count',len(rw),456)
# Use cardB exact syntactic classifier
abs_re=re.compile(r'0x([0-9a-fA-F]+)')
def t3cats(mnem,o):
    txt=(mnem+' '+o).lower(); out=[]
    for mm in abs_re.finditer(txt):
        g=int(mm.group(1),16)
        if not (0x10000<=g<=0xffffffff): continue
        if re.match(r'^mov\s+(?:byte|word|dword|qword)\s+ptr\s+\[0x%x\]\s*,'%g,txt) or re.match(r'^mov\s+\[0x%x\]\s*,'%g,txt): c='write'
        elif re.match(r'^mov\s+\w+\s*,\s*(?:byte|word|dword|qword)?\s*ptr\s+\[0x%x\]'%g,txt) or re.match(r'^mov\s+\w+\s*,\s*\[0x%x\]'%g,txt): c='read'
        elif re.match(r'^cmp\s+\w+\s*,\s*(?:byte|word|dword|qword)?\s*ptr\s+\[0x%x\]'%g,txt) or re.match(r'^cmp\s+\w+\s*,\s*\[0x%x\]'%g,txt): c='cmp_read'
        elif re.match(r'^push\s+0x%x$'%g,txt): c='push'
        elif re.match(r'^lea\s+\w+\s*,\s*\[0x%x\]'%g,txt): c='lea'
        elif re.match(r'^call\s+0x%x$'%g,txt) or re.match(r'^jmp\s+0x%x$'%g,txt): continue
        else: continue
        out.append((c,g))
    return out
global_refs={}
for a,b,m,o in rw:
    for c,g in t3cats(m,o):
        global_refs.setdefault(g,0); global_refs[g]+=1
chk('B_T3_distinct_globals',len(global_refs),15)
for g in (0xabfda0,0xabfda4,0xabfdb0,0xabfdb4):
    chk(f'B_T3_global_{g:x}_present',g in global_refs,True)

# PE mapping for abf globals: virtual range test
def in_virtual(va):
    rva=va-0x400000
    for name,sva,vs,rs,rp in secs:
        if sva<=rva<sva+max(vs,rs): return name
    return None
for g in (0xabfd70,0xabfda0,0xabfda4,0xabfda8,0xabfdac,0xabfdad,0xabfdb0,0xabfdb4):
    chk(f'B_T4_virtual_{g:x}',in_virtual(g),'.data')
# virtual-only means delta beyond RawSize => no file bytes
for g in (0xabfd70,0xabfda0,0xabfda4,0xabfdb0,0xabfdb4):
    rva=g-0x400000; delta=rva-0x412000
    chk(f'B_T4_virtualonly_{g:x}',delta>=0x6c000,True)

# edges
def edges(target):
    return [a for a,b,m,o in insns if m in ('call','jmp') and re.fullmatch(r'0x[0-9a-f]+',o) and int(o,16)==target]
chk('B_T5_edge_5d7ce0',edges(0x5d7ce0),[0x52caf6])
chk('B_T5_edge_5d82b0',edges(0x5d82b0),[])
chk('B_T5_edge_52c9c4',edges(0x52c9c4),[])
chk('B_T5_edge_byte',by_addr[0x52caf6][1],'e8e5b10a00')

# ---- file discipline ----
for f in ('_r295d/a/cardA.py','_r295d/a/cardA.txt','_r295d/b/cardB.py','_r295d/b/cardB.txt'):
    d=open(ROOT+'/'+f,'rb').read()
    chk(f'DISC_backtick_{f}',d.count(b'`'),0)
    chk(f'DISC_CR_{f}',d.count(b'\r'),0)

# source hashes
for f in ('_r281_lead/insn.tsv','ra2bench/gamemd.exe','out/reverse/symbols.json'):
    h=hashlib.sha256(open(ROOT+'/'+f,'rb').read()).hexdigest()
    print(f'SHA {f} {h}')
for tag,status,gotval,expval in results:
    print(f'{tag}: {status} got={gotval} exp={expval}')
fails=[r for r in results if r[1]=='FAIL']
print(f'RECALC TOTAL={len(results)} PASS={len(results)-len(fails)} FAIL={len(fails)}')
for r in fails: print('FAILDETAIL',r)
sys.exit(1 if fails else 0)
