#!/usr/bin/env python3
# R293X audit part 2: A3 byte-precise coverage, A4, B1, B2, B3. Read-only.
import pathlib, hashlib, re, struct, pefile
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'; TSV = ROOT/'_r281_lead/insn.tsv'
raw = EXE.read_bytes()
pe = pefile.PE(str(EXE)); sec = next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE = 0x400000 + sec.VirtualAddress; OFF = sec.PointerToRawData
rows=[]
for line in TSV.open():
    a,b,m,o = line.rstrip('\n').split('\t')
    rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n]
def disp(tok):
    tok=tok.strip()
    return int(tok,16) if tok.startswith('0x') else int(tok,10)
def parse_mem(dst):
    mm=re.match(r'^(byte|word|dword|qword|tbyte)\s+ptr\s+\[([^\]]+)\]$', dst.strip())
    if not mm: return None
    size={'byte':1,'word':2,'dword':4,'qword':8,'tbyte':10}[mm.group(1)]
    inner=mm.group(2); parts=[p.strip() for p in inner.split('+')]
    base=parts[0].split('*')[0].strip(); d=0; idxr=None; scale=None
    for p in parts[1:]:
        if re.fullmatch(r'(0x[0-9a-fA-F]+|\d+)', p): d+=disp(p)
        elif '*' in p:
            t=p.split('*'); idxr=t[0].strip(); scale=int(t[1],16) if t[1].startswith('0x') else int(t[1])
        else: idxr=p
    return (size,base,idxr,scale,d)

print('== A3 byte-precise coverage of ctor 0x58bdc0 (corrected disp parse) ==')
i0=idx[0x58bdc0]; j=i0
while rows[j][2]!='ret': j+=1
ctor=rows[i0:j+1]
WR=set(); WRITE=[]
for a,b,m,o in ctor:
    dst=o.split(',')[0]
    pm=parse_mem(dst)
    print('  %08x %-20s %s'%(a,b.hex(),o))
    if not pm: continue
    size,base,idxr,scale,d=pm
    if base!='eax' or idxr: 
        print('     NON_EAX_BASE base=%s idx=%s'%(base,idxr)); continue
    WRITE.append((a,size,d))
    for k in range(size): WR.add(d+k)
print('A3_write_insn_count', len(WRITE), 'sum_bytes', sum(s for _,s,_ in WRITE))
print('A3_byte_coverage', len(WR))
runs=[]; s=p=None
for x in sorted(WR):
    if s is None: s=p=x
    elif x==p+1: p=x
    else: runs.append((s,p)); s=p=x
runs.append((s,p))
print('A3_ranges', [('0x%x'%a if a==b else '0x%x..0x%x'%(a,b)) for a,b in runs])
print('A3_gap_bytes', [hex(x) for x in range(0,0x50) if x not in WR], 'count', len([x for x in range(0x50) if x not in WR]))
starts=sorted({d for _,_,d in WRITE})
print('A3_disp_start_count', len(starts), [hex(x) for x in starts])
print('A3_lead_23_vs_actual: lead had 0x8?', 0x8 in [int(x,16) for x in []] or 'see-below')

print('\n== A4: function 0x585cf9..0x585eda ==')
ei=idx[0x585cf9]
# end: find ret at/after entry that ends function (card: ret at 0x585eda)
k=ei; body=[]
while k<len(rows):
    body.append(rows[k])
    if rows[k][0]==0x585eda: break
    k+=1
print('entry', hex(body[0][0]), 'end', hex(body[-1][0]), 'count', len(body), 'lastins', body[-1][1].hex(), body[-1][2])
print('func_instr_count_claim_156', len(body))
ci=idx[0x585d4e]
print('call_at_585d4e', rows[ci][1].hex(), rows[ci][3], '-> %x'%(ci and (0x585d4e+5+struct.unpack('<i',rows[ci][1][1:5])[0])))
post=rows[ci:ci+21]
print('post_call_20_insns:')
for a,b,m,o in post[1:]:
    print('   %08x %-18s %s %s'%(a,b.hex(),m,o))
print('post_call_writes_to_eax_base:', [(hex(a),o) for a,b,m,o in post[1:] if re.search(r'\[eax',o)])
print('post_call_writes_to_esi_base:', [(hex(a),o) for a,b,m,o in post[1:] if re.search(r'\[esi',o)])
gapw=[]
for a,b,m,o in body:
    pm=parse_mem(o.split(',')[0])
    if pm and pm[1]=='eax' and pm[2] is None:
        size,d=pm[0],pm[4]
        c=set(range(d,d+size))
        if c & set(range(4,8)) or c & set(range(0x4c,0x50)): gapw.append((hex(a),o))
print('func_gap_writes', len(gapw), gapw)
print('func_all_eax_writes:', [(hex(a),o.split(',')[0]) for a,b,m,o in body if parse_mem(o.split(',')[0]) and parse_mem(o.split(',')[0])[1]=='eax'])
print('func_rets', [(hex(a),b.hex()) for a,b,m,o in body if m=='ret'])
# does eax get reloaded inside function before 0x585d83?
print('eax_clobber_between_call_and_585d83:', [(hex(a),o) for a,b,m,o in post[1:] if a<=0x585d83 and (o.startswith('eax') or ', eax' in o or 'eax' == o.split(',')[0].strip())])
print('allocator 0x7c8e17 target check at 0x585d32:', rows[idx[0x585d32]][1].hex(), rows[idx[0x585d32]][3])
