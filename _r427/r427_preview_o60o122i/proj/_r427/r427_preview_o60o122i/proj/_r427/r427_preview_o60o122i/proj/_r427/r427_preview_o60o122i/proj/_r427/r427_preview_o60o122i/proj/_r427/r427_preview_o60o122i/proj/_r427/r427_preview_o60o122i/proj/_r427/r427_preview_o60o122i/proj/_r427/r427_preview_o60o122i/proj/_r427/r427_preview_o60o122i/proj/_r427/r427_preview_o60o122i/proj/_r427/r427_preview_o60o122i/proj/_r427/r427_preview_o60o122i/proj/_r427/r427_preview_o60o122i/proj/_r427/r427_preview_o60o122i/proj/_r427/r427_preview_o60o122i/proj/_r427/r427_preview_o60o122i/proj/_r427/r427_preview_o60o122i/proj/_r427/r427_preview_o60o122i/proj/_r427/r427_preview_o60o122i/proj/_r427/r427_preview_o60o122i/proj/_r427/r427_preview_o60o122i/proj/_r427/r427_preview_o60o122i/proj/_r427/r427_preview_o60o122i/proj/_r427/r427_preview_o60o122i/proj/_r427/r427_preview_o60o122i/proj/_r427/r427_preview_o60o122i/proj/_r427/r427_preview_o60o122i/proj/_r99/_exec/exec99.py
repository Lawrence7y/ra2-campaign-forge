#!/usr/bin/env python3
"""R99-T1 independent recomputation of indexed indirect jump-table entry legality.
Reads live /tmp/r93_disasm.txt and ra2bench/gamemd.exe. Writes only into _r99/_exec/.
"""
import re, struct, hashlib, random, json, os, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = ROOT + '/ra2bench/gamemd.exe'
DIS  = '/tmp/r93_disasm.txt'
OUT  = ROOT + '/_r99/_exec'

def log(*a):
    s=' '.join(str(x) for x in a)
    print(s)
    LOG.write(s+'\n'); LOG.flush()

LOG=open(OUT+'/exec99.log','w')

# ---------- 1. PE header: ImageBase + sections (no hardcoded addresses) ----------
import pefile
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii','replace')
    va   = IB + s.VirtualAddress
    vs   = s.Misc_VirtualSize
    rs   = s.SizeOfRawData
    rp   = s.PointerToRawData
    SECS.append({'name':name, 'va':va, 'end':va+vs, 'raw':rp, 'rawend':rp+rs})
TEXT = next(x for x in SECS if x['name']=='.text')
TEXT_LO, TEXT_HI = TEXT['va'], TEXT['end']          # 0x401000 .. 0x7e038d
data = open(EXE,'rb').read()

def rva_off(va):
    for s in SECS:
        if s['va'] <= va < s['va']+min(s['end']-s['va'], s['rawend']-s['raw']):
            return s['raw'] + (va-s['va'])
    return None

def dword(va):
    o = rva_off(va)
    if o is None or o+4 > len(data): return None
    return struct.unpack_from('<I',data,o)[0]

def sec_name(va):
    for s in SECS:
        if s['va'] <= va < s['end']: return s['name']
    return '?'

def mapped(va):
    return any(s['va'] <= va < s['end'] for s in SECS)

log('PE ImageBase =', hex(IB))
for s in SECS: log('SEC', s['name'], hex(s['va']), hex(s['end']))
log('TEXT range', hex(TEXT_LO), hex(TEXT_HI))
log('exe sha256[:16]', hashlib.sha256(data).hexdigest()[:16])
h=hashlib.sha256()
with open(DIS,'rb') as f:
    for c in iter(lambda:f.read(1<<20),b''): h.update(c)
log('dis sha256[:16]', h.hexdigest()[:16])

# ---------- instruction stream (streaming, no full Capstone objects) ----------
LINE = re.compile(r'^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)\s+(.*)$')
MNEM = re.compile(r'^([a-zA-Z][a-zA-Z0-9.]*)\s*(.*)$')
starts=[]; starts_set=set(); mnem=[]; JTXT={}
nline=0
with open(DIS,errors='replace') as f:
    for line in f:
        m=LINE.match(line)
        if not m: continue
        if not m.group(3).strip(): continue
        nline+=1
        addr=int(m.group(1),16)
        starts.append(addr); starts_set.add(addr)
        t=m.group(3).strip()
        mm=MNEM.match(t)
        if not mm: mnem.append(''); continue
        op=mm.group(1).lower(); rest=mm.group(2).strip()
        mnem.append(op)
        if op not in ('jmp','call'): continue
        d=0; first=rest
        for k,ch in enumerate(rest):
            if ch=='[': d+=1
            elif ch==']': d-=1
            elif ch==',' and d==0: first=rest[:k]; break
        if '*' in first: JTXT[len(starts)-1]=first.strip()
N=len(starts)
IDX={a:i for i,a in enumerate(starts)}
log('ins lines=%d starts=%d jtxt=%d' % (nline,N,len(JTXT)))

# ---------- 2. strict parse of index-reg-only, no base-reg, immediate base ----------
REG32={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
SC={'1','2','4','8'}
IDXRE=re.compile(r'^\s*(?:DWORD PTR\s+)?\[([^\]]*\*[^\]]*)\]\s*$')
def parse_base(inner):
    toks=[t.strip() for t in inner.replace('-','+-').split('+') if t.strip()]
    ni=nb=0; im=None
    for t in toks:
        if '*' in t:
            r,_,s=t.partition('*')
            if r.strip() not in REG32 or s.strip() not in SC: return None
            ni+=1
        elif t in REG32: nb+=1
        else:
            try: im=int(t,0)
            except ValueError: return None
    if ni!=1 or nb or im is None: return None
    return im

SITES={}; UNRES=[]
for i,f in JTXT.items():
    m=IDXRE.match(f)
    b=parse_base(m.group(1)) if m else None
    if b is None: UNRES.append((starts[i],f))
    else: SITES[i]=b
BASES=sorted(set(SITES.values()))
log('TASK1 sites=%d strict=%d unres=%d distinct_bases=%d' % (len(JTXT),len(SITES),len(UNRES),len(BASES)))
log('TASK1 unres_sites=%s' % ','.join('%s:%s'%(hex(a),f) for a,f in UNRES))
for a,f in UNRES: log('UNRES',hex(a),f)

# ---------- table reader ----------
def read_table(base, shift=0, lo=TEXT_LO, hi=TEXT_HI, anysec=False):
    entries=[]
    for k in range(4096):
        v=dword(base+shift+4*k)
        if v is None: break
        if anysec:
            ok=mapped(v)
        else:
            ok=lo<=v<hi
        if not ok: break
        entries.append(v)
    return entries

TAB={}; TAB4={}
for b in BASES:
    TAB[b]=read_table(b,0)
    TAB4[b]=read_table(b,4)
def tabstats(T):
    ne=sum(1 for v in T.values() if v)
    em=len(T)-ne
    en=sum(len(v) for v in T.values())
    ds=len({x for v in T.values() for x in v})
    return ne,em,en,ds
a0=tabstats(TAB); a4=tabstats(TAB4)
log('TASK1 tab0 nonempty=%d empty=%d entries=%d distinct=%d' % a0)
log('TASK1 tab4 nonempty=%d empty=%d entries=%d distinct=%d' % a4)
S0={x for v in TAB.values() for x in v}; S4={x for v in TAB4.values() for x in v}
log('TASK1 shift4 added=%d dropped=%d' % (len(S4-S0),len(S0-S4)))

# ---------- TASK 2: the 12 new targets ----------
NEW12=[0x7ca100,0x7ca12c,0x7ca150,0x7ca288,0x7ca2a8,0x7ca2d0,
       0x7d0a90,0x7d0abc,0x7d0ae0,0x7d0c18,0x7d0c38,0x7d0c60]
# provenance: (base,index) pairs that produce target under shift=4
prov={}
for b,ents in TAB4.items():
    for k,v in enumerate(ents): prov.setdefault(v,[]).append((b,k))
for t in NEW12:
    w0=dword(t)
    isstart=t in starts_set
    plist=prov.get(t,[])
    log('TASK2 target=%s is_insn_start=%s producers=%s' % (hex(t),isstart,
        ','.join('(%s,%d)'%(hex(b),k) for b,k in plist)))
    for b,k in plist:
        z=dword(b)  # value at offset 0 of this base
        log('  base=%s idx=%d word0=%s in_text=%s is_insn_start=%s' %
            (hex(b),k,hex(z) if z is not None else 'None',
             TEXT_LO<=z<TEXT_HI if z is not None else False, z in starts_set if z is not None else False))
# bases that are empty at shift 0 but nonempty at shift 4
only4=[b for b in BASES if not TAB[b] and TAB4[b]]
log('TASK2 only_shift4_nonempty=%s' % ','.join(hex(b) for b in only4))
for b in only4:
    vals=[]
    for k in range(-8,8):
        a=b+4*k; v=dword(a)
        vals.append('%s:%s/%s'%(hex(a),hex(v) if v is not None else 'None',sec_name(a)))
    log('TASK2 dump base=%s : %s' % (hex(b),' '.join(vals)))

# ---------- TASK 3: legality = in .text AND instruction start ----------
def legal(v): return TEXT_LO<=v<TEXT_HI and v in starts_set
full=[]; partial=[]
bad_targets=set()
for b,ents in TAB.items():
    if not ents: continue
    bad=[v for v in ents if not legal(v)]
    if bad:
        partial.append((b,bad)); bad_targets.update(bad)
    else: full.append(b)
log('TASK3 nonempty=%d all_legal=%d with_illegal=%d illegal_targets=%d' %
    (sum(1 for v in TAB.values() if v),len(full),len(partial),len(bad_targets)))
log('TASK3 illegal_targets=%s' % ','.join(hex(x) for x in sorted(bad_targets)))
log('TASK3 illegal_bases=%s' % ','.join(hex(b) for b,_ in partial))
newlegal=[t for t in NEW12 if legal(t)]
log('TASK3 new12_survivors=%d %s' % (len(newlegal),','.join(hex(x) for x in newlegal)))

# ---------- TASK 4 controls ----------
# A: any mapped section
TA={b:read_table(b,0,anysec=True) for b in BASES}
aa=tabstats(TA)
log('TASK4A anysec nonempty=%d empty=%d entries=%d distinct=%d delta_distinct=%d' %
    (aa+(aa[3]-a0[3],)))

# B: base +1 byte
T1={b:read_table(b,1) for b in BASES}
b1=tabstats(T1); S1={x for v in T1.values() for x in v}
log('TASK4B shift1 nonempty=%d empty=%d entries=%d distinct=%d' % b1)
if not S1: log('TASK4B 这条控制没有判别力，因为它把集合打成空集')
else: log('TASK4B distinct targets %s' % ','.join(hex(x) for x in sorted(S1)[:20]))

# C: random 200 tables, seed 20261117
seed=20261117
rng=random.Random(seed)
ne_all=[b for b in BASES if TAB[b]]
samp=rng.sample(ne_all,min(200,len(ne_all)))
ok=sum(1 for b in samp if all(legal(v) for v in TAB[b]))
log('TASK4C seed=%d sample=200 all_legal=%d ratio=%.4f' % (seed,ok,ok/200))
log('TASK4C sample_bases=%s' % ','.join(hex(b) for b in samp))

json.dump({'sites':len(JTXT),'strict':len(SITES),'bases':len(BASES),
           'tab0':a0,'tab4':a4,'added':len(S4-S0),'dropped':len(S0-S4),
           'all_legal':len(full),'partial':len(partial),'bad_targets':sorted(bad_targets),
           'new12_survivors':newlegal,'anysec':aa,'shift1':b1,'ctrlC':(seed,ok)},
          open(OUT+'/exec99.json','w'),indent=2)
LOG.close()
