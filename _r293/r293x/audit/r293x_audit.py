#!/usr/bin/env python3
# R293X cross-family audit recalc. Read-only. One run, all evidence.
import pathlib, hashlib, json, re, struct, pefile
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'; TSV = ROOT/'_r281_lead/insn.tsv'
raw = EXE.read_bytes(); sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(EXE)); sec = next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE = 0x400000 + sec.VirtualAddress; OFF = sec.PointerToRawData
TSIZE = sec.Misc_VirtualSize
rows=[]
for line in TSV.open():
    a,b,m,o = line.rstrip('\n').split('\t')
    rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n]
def ct(a,b):
    if b[:1]!=b'\xe8' or len(b)!=5: return None
    return a+5+struct.unpack('<i',b[1:5])[0]
print('== BASELINE ==')
print('exe_sha256', sha)
print('tsv_sha256', hashlib.sha256(TSV.read_bytes()).hexdigest())
print('tsv_rows', len(rows), 'ascending', all(rows[i-1][0]<rows[i][0] for i in range(1,len(rows))))
print('text_base %x raw_ptr %x vsize %x'%(BASE,OFF,TSIZE))
print('symbols_sha256', hashlib.sha256((ROOT/'out/reverse/symbols.json').read_bytes()).hexdigest())

print('\n== A1: ctor 0x58bdc0 body ==')
# find body end: first ret from entry
i0=idx[0x58bdc0]
j=i0
while j<len(rows) and rows[j][2]!='ret':
    j+=1
ctor=rows[i0:j+1]
print('entry', hex(ctor[0][0]), 'last', hex(ctor[-1][0]), 'count', len(ctor))
rets=[(hex(a),b.hex()) for a,b,m,o in ctor if m=='ret']
print('rets_in_body', rets)
print('prev_insn_before_entry', hex(rows[i0-1][0]), rows[i0-1][1].hex(), rows[i0-1][2], rows[i0-1][3])
match=sum(1 for a,b,m,o in ctor if at(a,len(b))==b)
print('pe_tsv_match', match, '/', len(ctor))
for a,b,m,o in ctor:
    print('  %08x %-22s %s %s'%(a,b.hex(),m,o))
# byte-level write coverage for [reg+disp] destinations in ctor
def writeregs(m,o):
    return m in ('mov','movzx','movsx','movups','movaps','or','and','add','sub','xor','inc','dec','not','neg')
WR=set()
for a,b,m,o in ctor:
    if '[' not in o: continue
    dst=o.split(',')[0].strip()
    if '[' not in dst: continue
    mm=re.match(r'^(byte|word|dword|qword|tbyte)?\s*(?:ptr\s*)?\[([a-z0-9\*\+ ]+)\]$', dst)
    if not mm: 
        print('  unparsed_dst', hex(a), o); continue
    size={'byte':1,'word':2,'dword':4,'qword':8,'tbyte':10}.get(mm.group(1) or 'dword',4)
    inner=mm.group(2)
    base=inner.split()[0].split('+')[0].split('*')[0]
    d=None
    m2=re.search(r'\+ (0x[0-9a-f]+)', inner)
    if m2: d=int(m2.group(1),16)
    print('  WRITE %08x size%d base=%s disp=%s  %s'%(a,size,base,('0x%x'%d if d is not None else '0'),o))
    if base=='eax':
        d=d or 0
        for k in range(size): WR.add(d+k)
print('A3_eax_byte_coverage', len(WR), 'gaps', [hex(x) for x in range(0,0x50) if x not in WR])
print('A3_eax_coverage_ranges', end=' ')
runs=[]; s=None; p=None
for x in sorted(WR):
    if s is None: s=p=x
    elif x==p+1: p=x
    else: runs.append((s,p)); s=p=x
if s is not None: runs.append((s,p))
print([ (('0x%x'%a) if a==b else ('0x%x..0x%x'%(a,b))) for a,b in runs])
# dword-start set (lead style: only eax-based operands, disp only)
starts=set()
for a,b,m,o in ctor:
    dst=o.split(',')[0].strip()
    mm=re.search(r'\[eax(?: \+ (0x[0-9a-f]+))?\]',dst)
    if mm: starts.add(int(mm.group(1),16) if mm.group(1) else 0)
print('A3_dword_start_count', len(starts), sorted(hex(x) for x in starts))

print('\n== A2: E8 direct callers of 0x58bdc0 ==')
callers=[(a,ct(a,b),b.hex()) for a,b,m,o in rows if ct(a,b)==0x58bdc0]
print('count', len(callers))
for a,t,bx in callers: print('  %08x -> %08x bytes %s'%(a,t,bx))
near=[(hex(a),hex(ct(a,b))) for a,b,m,o in rows if ct(a,b) and 0x58b000<=ct(a,b)<=0x58c000]
print('E8 targets in 0x58b000..0x58c000:', len(near), near)
# also E9 jmps into ctor and indirect calls
ind=[(hex(a),b.hex(),m,o) for a,b,m,o in rows if m in ('call','jmp') and o.startswith('call e') is False and ('58bdc0' in o)]
print('indirect/other refs to 58bdc0', ind)
# function entry predecessor check: is there a jmp target 0x58bdc0 anywhere
jmps=[(hex(a),b.hex(),m,o) for a,b,m,o in rows if m=='jmp' and '0x58bdc0' in o]
print('jmp refs to 58bdc0', len(jmps), jmps[:10])
ret_refs=[(hex(a),b.hex(),m,o) for a,b,m,o in rows if '0x58bdc0' in o and m not in ('call','jmp')]
print('other refs 58bdc0', len(ret_refs), ret_refs[:10])
