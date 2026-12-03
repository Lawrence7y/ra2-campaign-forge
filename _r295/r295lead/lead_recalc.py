#!/usr/bin/env python3
# R295 lead independent recalculation: member vptr host chain + heap API thunks.
# Single-shot, all evidence, positive/negative controls, self-test.
# No backticks anywhere.
import collections, hashlib, json, os, re, struct, sys

BASE='/home/t628/projects/ra2-campaign-forge'
INSN=os.path.join(BASE,'_r281_lead','insn.tsv')
BIN=os.path.join(BASE,'ra2bench','gamemd.exe')
SYM=os.path.join(BASE,'out','reverse','symbols.json')
OUT=os.path.join(BASE,'_r295','r295lead','lead_recalc.txt')

def hx(v): return '0x%x'%v
def pi(s):
    s=s.strip().lower()
    try: return int(s,16) if s.startswith('0x') else int(s,10)
    except: return None

# load insn index once (1.39M lines, 42MB)
idx={}
with open(INSN) as f:
    for line in f:
        a,raw,m,o=line.rstrip('\n').split('\t')
        idx[int(a,16)]=(raw,m,o)
addrs=sorted(idx)
import bisect

def window(a,n=40):
    i=bisect.bisect_left(addrs,a)
    return [(x,)+idx[x] for x in addrs[max(0,i-n):i+n+1]]

def first_ret(a,limit=500):
    i=bisect.bisect_left(addrs,a)
    for x in addrs[i:i+limit]:
        if idx[x][1].startswith('ret'): return x
    return None

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

# PE
data=open(BIN,'rb').read()
pe=struct.unpack_from('<I',data,0x3c)[0]
assert data[pe:pe+4]==b'PE\0\0'
machine,nsec=struct.unpack_from('<HH',data,pe+4)
opt=pe+24
magic=struct.unpack_from('<H',data,opt)[0]
imagebase=struct.unpack_from('<I',data,opt+28)[0]
sections=[]
so=opt+struct.unpack_from('<H',data,pe+20)[0]
for i in range(nsec):
    o=so+i*40
    name=data[o:o+8].rstrip(b'\0').decode(errors='replace')
    vs,va,rs,ptr=struct.unpack_from('<IIII',data,o+8)
    sections.append((name,va,vs,rs,ptr))
def rva2off(rva):
    for name,va,vs,rs,ptr in sections:
        if va<=rva<va+max(vs,rs): return ptr+(rva-va)
    return None
def va_bytes(va,n):
    o=rva2off(va-imagebase)
    return data[o:o+n] if o is not None else b''
def pe_hex(va,n=8): return va_bytes(va,n).hex()

# symbols
sym=json.load(open(SYM))
vtmap={}
for name,c in sym.get('classes',{}).items():
    if not isinstance(c,dict): continue
    for k in ('vtable_addr','vtab_addr','vftable_addr','vtable','vt'):
        v=c.get(k)
        if isinstance(v,int): vtmap.setdefault(v,[]).append(name)
        elif isinstance(v,str) and v.lower().startswith('0x'): vtmap.setdefault(int(v,16),[]).append(name)

results=[]
def rec(name,cond,detail):
    results.append((name,bool(cond),detail))
    print(('PASS ' if cond else 'FAIL ')+name+' :: '+detail)

print('=== SOURCE BASELINE ===')
for p in [INSN,BIN,SYM]: print(p,sha(p)[:16])
print('machine 0x%x nsec %d imagebase 0x%x'%(machine,nsec,imagebase))
print('sections',sections)

print()
print('=== Q1 esi assignment chain in 0x5c1470 ===')
a=0x5c1470; r=first_ret(a)
seg=[(x,)+idx[x] for x in addrs[bisect.bisect_left(addrs,a):bisect.bisect_right(addrs,r)]]
print('entry 0x%x first_ret 0x%x count %d'%(a,r,len(seg)))
vtw=[(0x5c14a5,0x7ee370),(0x5c14e1,0x7e4e78),(0x5c150b,0x7e4e78),(0x5c1530,0x7ee350),(0x5c1540,0x7ee27c)]
for addr,val in vtw:
    raw,m,o=idx[addr]
    print('VT %s %s %s %s -> 0x%x syms %s'%(hx(addr),raw,m,o,val,vtmap.get(val,[])[:4]))
    print('  PE',pe_hex(addr,8),'match',pe_hex(addr,len(bytes.fromhex(raw)))==raw)
    # nearest esi/edi assignment before
    si=bisect.bisect_left(addrs,addr)
    chain=[]
    for x in reversed(addrs[max(0,si-60):si]):
        rr,mm,oo=idx[x]
        if re.match(r'^(mov|lea|pop)\s+(esi|edi)\b',mm+' '+oo,re.I) or re.match(r'^mov\s+(esi|edi),',mm+' '+oo,re.I):
            chain.append('%s %s %s %s'%(hx(x),rr,mm,oo))
            if len(chain)>=4: break
    print('  recent esi/edi:',chain)

esiw=[]
for x,raw,m,o in seg:
    s=(m+' '+o).lower()
    if re.match(r'^(mov|lea|pop|xchg)\s+esi\b',s) or re.match(r'^mov\s+esi,',s):
        esiw.append((x,raw,m,o))
print('esi assignments count',len(esiw))
for x,raw,m,o in esiw: print('  ESI %s %s %s %s'%(hx(x),raw,m,o))

# direct call 0x5c1470 callers
callers=[]
cc='e8'
for x,raw,m,o in [(a,)+idx[a] for a in addrs]:
    if m.lower()!='call': continue
    n=pi(o)
    if n is None: continue
    if n==0x5c1470 or (n==x+5+pi(raw[2:]) if False else False):
        callers.append(x)
# proper: insn.tsv ops stores absolute target? inspect sample
print('sample E8 rows',[(hx(x),idx[x]) for x in addrs if idx[x][1]=='call'][:3])
# recompute via raw rel32
callers=[]
for x in addrs:
    raw,m,o=idx[x]
    if m.lower()!='call' or len(raw)<10: continue
    if pi(o)==0x5c1470: callers.append(x)
print('direct call 0x5c1470 by ops',[hx(x) for x in callers])
# factory 0x5d82b0 window
r2=first_ret(0x5d82b0)
print('factory 0x5d82b0 first_ret',hx(r2) if r2 else None)
for x in addrs[bisect.bisect_left(addrs,0x5d82b0):bisect.bisect_right(addrs,r2 or 0x5d82b0)]:
    raw,m,o=idx[x]
    if m.lower()=='call': print('  FACTORY call',hx(x),raw,m,o)

print()
print('=== Q2 heap thunks ===')
for ent in [0x7c9442,0x7c93e8]:
    rr=first_ret(ent)
    body=[(x,)+idx[x] for x in addrs[bisect.bisect_left(addrs,ent):bisect.bisect_right(addrs,rr)]]
    print('ENTRY %s first_ret %s count %d'%(hx(ent),hx(rr) if rr else 'NONE',len(body)))
    for x,raw,m,o in body: print('  %s %s %s %s'%(hx(x),raw,m,o))

# imports
imports={}
for i in range(nsec):
    pass
# use pefile if available
try:
    import pefile
    peobj=pefile.PE(BIN)
    for entry in peobj.DIRECTORY_ENTRY_IMPORT:
        dll=entry.dll.decode(errors='replace')
        for imp in entry.imports:
            if imp.name:
                imports[imp.address]=dll+'.'+imp.name.decode(errors='replace')
    print('imports total',len(imports))
    for k,v in sorted(imports.items()):
        if re.search(r'Heap(Alloc|Free)|malloc|free|operator|new|delete',v,re.I): print('  RELEVANT %s %s'%(hx(k),v))
except Exception as e:
    print('pefile unavailable',e)

print()
print('=== CONTROLS ===')
# write classifier
WM={'mov','movzx','movsx','add','sub','and','or','xor','inc','dec','neg','not','shl','shr','sar','adc','sbb','xchg','cmpxchg','pop'}
def iswrite(x):
    raw,m,o=idx[x]
    if m.lower() not in WM: return False
    first=o.split(',',1)[0].strip()
    return '[' in first and ']' in first
for x in [0x5c14a5,0x5c14e1,0x5c1540]: rec('write_control_%x'%x,iswrite(x),str(idx[x]))
for x in [0x5d5ec7]:
    rec('read_control_%x'%x,not iswrite(x),str(idx[x]))
# pe consistency
bad=[]
for addr in [0x5c14a5,0x5c14e1,0x5c150b,0x5c1530,0x5c1540]:
    raw=idx[addr][0]
    if pe_hex(addr,len(bytes.fromhex(raw)))!=raw: bad.append(hx(addr))
rec('pe_consistency_5vt',not bad,'bad='+str(bad))
# esi chain: all 4 vt writes must have an esi assignment in window
ok=True
for addr,val in vtw[:4]:
    si=bisect.bisect_left(addrs,addr)
    found=any(re.match(r'^(mov|lea|pop)\s+esi\b',(idx[x][1]+' '+idx[x][2]).lower()) for x in addrs[max(0,si-60):si])
    if not found: ok=False; print('no esi assign before',hx(addr))
rec('esi_assignment_before_each_vt',ok,'four vt writes checked')

print()
print('=== RESULT ===')
print('TOTAL',len(results),'PASS',sum(1 for _,c,_ in results if c),'FAIL',sum(1 for _,c,_ in results if not c))
open(OUT,'w').write('see stdout; generated by lead_recalc.py\n')
