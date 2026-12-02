import re,os,glob,hashlib,subprocess,collections,sys
import pefile

EXE='ra2bench/gamemd.exe'
TSV='_r281_lead/insn.tsv'
data=open(EXE,'rb').read()
pe=pefile.PE(EXE, fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress+IB, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
       s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def va2off(va):
    for v,vs,raw,rs,name in secs:
        if v<=va<v+max(vs,rs): return raw+(va-v)
    return None
def rb(va,n):
    o=va2off(va)
    return None if o is None else data[o:o+n]

print('=== PE ===')
print('imagebase',hex(IB),'filesize',len(data))
for v,vs,raw,rs,name in secs:
    print('sec %-8s va=%08x vsize=%08x raw=%08x rawsize=%08x'%(name,v,vs,raw,rs))
print('text_contains_58bdc0', hex(next(v for v,vs,raw,rs,n in secs if v<=0x58bdc0<v+max(vs,rs))))

# ---------- TSV stream ----------
fn={'578ea7':(0x578e5b,0x579009),'57a109':(0x57a0b9,0x57a310),
    '5856ff':(0x5856ae,0x585921),'585d4e':(0x585cf9,0x585eda),
    'ctor58bdc0':(0x58bdc0,0x58be20),'f58c2c0':(0x58c2c0,0x58c303),
    'thunk7c8e17':(0x7c8e17,0x7c8e30),'alloc7c9442':(0x7c9442,0x7c9490)}
fnins={k:[] for k in fn}
winlo,winhi=0x59e533,0x59e62f
win=[]
tgtset={0x578ea7,0x57a109,0x5856ff,0x585d4e,0x58bdef,0x58be0e,0x58bdc0,
        0x58bdf5,0x7c8e17,0x59e2ea,0x5f1966,0x59e574,0x59e57c,0x59e581,
        0x59e584,0x59e5f7,0x59e5fc,0x59e5ff,0x58c2c0}
tgt={}
recent=collections.deque(maxlen=25)
calls58bd=[];calls58c2=[]
cnt_d4=0;cnt_d4c=0;cnt_movwrites=0
gap_generic=[];gap_generic_abed=[]
cnt_gap_unfiltered=0
abed_refs=[]
n=0;first=[]
def first_operand(ops):
    depth=0;out=''
    for ch in ops:
        if ch=='[':depth+=1
        elif ch==']':depth-=1
        if ch==',' and depth==0:break
        out+=ch
    return out.strip()
def disp_end(op):
    m=re.search(r'\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]\s*$',op)
    return int(m.group(1),0) if m else None
def base_reg(op):
    m=re.search(r'\[\s*([a-z]{2,3})',op)
    return m.group(1) if m else None
GAPSET={4,5,6,7,0x4c,0x4d,0x4e,0x4f}
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: continue
        try: va=int(parts[0],16)
        except: continue
        hb=parts[1].strip(); mn=parts[2].strip(); ops='\t'.join(parts[3:]).strip()
        n+=1
        if n<=3: first.append((va,hb,mn,ops))
        for k,(lo,hi) in fn.items():
            if lo<=va<hi: fnins[k].append((va,hb,mn,ops))
        if winlo<=va<=winhi: win.append((va,hb,mn,ops))
        if va in tgtset: tgt[va]=(hb,mn,ops)
        if mn.startswith('call'):
            m=re.search(r'0x([0-9a-fA-F]+)',ops)
            if m:
                t=int(m.group(1),16)
                if t==0x58bdc0: calls58bd.append(va)
                if t==0x58c2c0: calls58c2.append(va)
        if '0xabed10' in ops: abed_refs.append(va)
        dest=first_operand(ops)
        if '[' in dest and mn.startswith('mov'):
            cnt_movwrites+=1
            d=disp_end(dest)
            if d==4: cnt_d4+=1
            if d==0x4c: cnt_d4c+=1
        if '[' in dest:
            d=disp_end(dest)
            if d in GAPSET:
                br=base_reg(dest)
                if br not in ('esp','ebp'):
                    cnt_gap_unfiltered+=1
                    ctx=list(recent)[-6:]
                    rec=(va,hb,mn,ops,d,br,ctx)
                    gap_generic.append(rec)
                    if any(('0xabed10' in o) for _,_,_,o in recent) or \
                       any(('eax*4' in o or 'shl' in o and ', 4' in o) for _,_,_,o in recent):
                        gap_generic_abed.append(rec)
        recent.append((va,mn,ops,hb))

print('\n=== TSV ===')
print('rows',n,'tsv_sha256',hashlib.sha256(open(TSV,'rb').read()).hexdigest())
print('first3',first)
print('mov_writes_total(dest mem)',cnt_movwrites,'disp4',cnt_d4,'disp4c',cnt_d4c,'sum',cnt_d4+cnt_d4c)
print('gap_generic_unfiltered_count',cnt_gap_unfiltered,'gap_generic_upstream_abed_or_scale',len(gap_generic_abed))
print('abed10_ref_insn_count',len(abed_refs))
print('calls_to_0x58bdc0_count',len(calls58bd),[hex(x) for x in calls58bd])
print('calls_to_0x58c2c0_count',len(calls58c2),[hex(x) for x in calls58c2])

print('\n=== E8 REL32 VERIFY (PE bytes) ===')
for va in (0x578ea7,0x57a109,0x5856ff,0x585d4e):
    b=rb(va,5); ts=tgt.get(va)
    rel=int.from_bytes(b[1:5],'little',signed=True)
    print(hex(va),'bytes',b.hex(),'tsv',ts[0] if ts else None,
          'tsv_operand',ts[2] if ts else None,
          'rel32',rel,'target',hex(va+5+rel))

print('\n=== CALLERS: allocation + object origin ===')
for k in ('578ea7','57a109','5856ff','585d4e'):
    lo,hi=fn[k]
    ins=fnins[k]
    print('--',k,'entry',hex(lo),'end',hex(hi),'insn_count',len(ins),
          'first',[(hex(a),m,o) for a,h,m,o in ins[:3]],
          'last',[(hex(a),m,o) for a,h,m,o in ins[-3:]])
    alloc=[(hex(a),o) for a,h,m,o in ins if m.startswith('call') and '0x7c8e17' in o]
    c2=[(hex(a),o) for a,h,m,o in ins if m.startswith('call') and '0x58c2c0' in o]
    print('   alloc_calls',alloc)
    print('   grid_calls',c2)

print('\n=== CTOR 0x58bdc0 BODY ===')
for a,h,m,o in fnins['ctor58bdc0']:
    print('  %08x %-20s %s %s'%(a,h,m,o))
c7=[x for x in fnins['ctor58bdc0'] if x[1].lower().startswith('c7')]
print('ctor_insn_count',len(fnins['ctor58bdc0']))
print('ctor_c7_insns',[(hex(a),h,m,o) for a,h,m,o in c7])
print('ctor_writes_disp0',[(hex(a),h,m,o) for a,h,m,o in fnins['ctor58bdc0'] if '[' in first_operand(o) and disp_end(first_operand(o)) in (0,None) and 'ptr [eax]' in o])
print('ctor_any_write_to_offset0_4byte',[(hex(a),h,m,o) for a,h,m,o in fnins['ctor58bdc0'] if re.search(r'dword ptr \[eax\s*\]',o) or re.search(r'dword ptr \[eax \+ 0\]',o)])

print('\n=== GRID ACCESSOR 0x58c2c0 ===')
for a,h,m,o in fnins['f58c2c0'][:25]:
    print('  %08x %-20s %s %s'%(a,h,m,o))

print('\n=== ALLOC THUNK 0x7c8e17 / 0x7c9442 ===')
for k in ('thunk7c8e17','alloc7c9442'):
    for a,h,m,o in fnins[k][:12]:
        print('  %s %08x %-20s %s %s'%(k,a,h,m,o))

print('\n=== WINDOW 0x59e533..0x59e62f ===')
print('window_insn_count',len(win))
for a,h,m,o in win:
    print('  %08x %-20s %s %s'%(a,h,m,o))

print('\n=== GAP-GENERIC CANDIDATES (upstream abed10/scale) ===')
for va,hb,mn,ops,d,br,ctx in gap_generic_abed:
    print('  %08x %-16s %s %s | disp=%s base=%s'%(va,hb,mn,ops,d,br))
    for a2,m2,o2,h2 in ctx: print('      ctx %08x %s %s'%(a2,m2,o2))
if not gap_generic_abed: print('  NONE')

print('\n=== PER-FUNCTION GAP WRITES (func ranges) ===')
for k in ('578ea7','57a109','5856ff','585d4e'):
    hits=[]
    for a,h,m,o in fnins[k]:
        dest=first_operand(o)
        if '[' in dest and disp_end(dest) in GAPSET and base_reg(dest) not in ('esp','ebp'):
            hits.append((hex(a),h,m,o))
    print(' ',k,'hits',len(hits),hits[:5])

print('\n=== BYTE CONTROLS PE RAW vs TSV ===')
checks=[(0x59e2ea,'8b4c1138'),(0x58bdef,'894838'),(0x58be0e,'c6404a01'),
        (0x5f1966,'8b4e38'),(0x58bdc0,'8bc1'),(0x7c8e17,'6a01'),
        (0x578ea7,'e8142f0100'),(0x57a109,'e8b21c0100'),
        (0x5856ff,'e8bc660000'),(0x585d4e,'e86d600000'),
        (0x58bdf5,'c74040ffffffff'),(0x58c2c0,None)]
pc=0;fc=0
for va,exp in checks:
    b=rb(va,len(exp)) if exp else rb(va,32)
    ts=tgt.get(va)
    ok=(b.hex()==exp) if exp else True
    if ts: ok = ok and (b.hex().startswith(ts[0].lower()) or ts[0].lower().startswith(b.hex()))
    print(hex(va),'exp',exp,'pe',b.hex(),'tsv',ts[0] if ts else None,'tsv_op',ts[2] if ts else None,'PASS' if ok else 'FAIL')
    pc+=ok; fc+=(not ok)
print('BYTE_CONTROL pass',pc,'fail',fc)
