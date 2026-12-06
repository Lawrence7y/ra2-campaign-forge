#!/usr/bin/env python3
# R297AO lead-side independent recomputation (rule D). One TSV streaming pass,
# small PE reads only, no whole-text detail disassembly, no dynamic claims.
# LF only, no backticks.
from pathlib import Path
import hashlib, struct
from collections import defaultdict

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
EX_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EX_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
LOG = []
def chk(name, got, exp):
    ok = got == exp
    LOG.append((name, ok, got, exp))
    return ok
def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''): h.update(c)
    return h.hexdigest()

chk('tsv_sha', sha(TSV), EX_TSV)
chk('pe_sha', sha(PE), EX_PE)
rows = []
for line in TSV.open():
    f = line.rstrip('\n').split('\t')
    if len(f) >= 4: rows.append((int(f[0],16), bytes.fromhex(f[1]), f[2], f[3]))
chk('row_count', len(rows), 1392706)
idx = {a:i for i,(a,b,m,o) in enumerate(rows)}

KEYS = {0x5bda68,0x5be0b4,0x6922cb,0x6d1770,0x6d17b1,0x6d1779}
def bodies(skip_nops):
    out = {}; cur = 0
    for i,(a,b,m,o) in enumerate(rows):
        if i == 0 or rows[i-1][2] == 'ret':
            cur = i
            while skip_nops and cur < len(rows) and rows[cur][2] == 'nop': cur += 1
        if a in KEYS:
            end = next((q for q in range(i,len(rows)) if rows[q][2]=='ret'), len(rows)-1)
            out[a] = (rows[cur][0], rows[end][0])
    return out
bF, bN = bodies(True), bodies(False)
chk('store_bodyF', bF, {0x5bda68:(0x5bda40,0x5bda75),0x5be0b4:(0x5bdf70,0x5be6bf),
    0x6922cb:(0x692290,0x6922d8),0x6d1770:(0x6d1770,0x6d17ae),
    0x6d17b1:(0x6d17b1,0x6d17ec),0x6d1779:(0x6d1770,0x6d17ae)})
chk('dispatch_bodyN', (bN[0x6d1770],bN[0x6d17b1]), ((0x6d176e,0x6d17ae),(0x6d17b1,0x6d17ec)))

# opcode c7 = mov r/m32, imm32. ModRM is byte 1, not byte 0.
STORES = {0x5bda68:(2,0,6,0x5518,0x7e195c),0x5be0b4:(2,0,5,0x5518,0x7e195c),
          0x6922cb:(2,0,6,0x5518,0x7f108c)}
store_info = []
for a, exp in STORES.items():
    b = rows[idx[a]][1]
    modrm = b[1]
    got = ((modrm>>6)&3, (modrm>>3)&7, modrm&7,
           int.from_bytes(b[2:6],'little'), int.from_bytes(b[6:10],'little'))
    store_info.append((hex(a), got, b.hex()))
    chk('store_modrm_'+hex(a), got, exp)
chk('all_stores_reg_base_disp5518',
    all(v[1][0]==2 and v[1][1]==0 and v[1][3]==0x5518 for v in store_info), True)

edges = []
for a,b,m,o in rows:
    t = None; kind = None
    if m=='call' and len(b)==5 and b[0]==0xe8:
        t = a+5+int.from_bytes(b[1:],'little',signed=True); kind='e8'
    elif m=='jmp' and len(b)==5 and b[0]==0xe9:
        t = a+5+int.from_bytes(b[1:],'little',signed=True); kind='e9'
    elif m=='jmp' and len(b)==2 and b[0]==0xeb:
        t = a+2+int.from_bytes(b[1:],'little',signed=True); kind='eb'
    elif len(b)==2 and 0x70<=b[0]<=0x7f:
        t = a+2+int.from_bytes(b[1:],'little',signed=True); kind='7x'
    if t is not None: edges.append((a,t,kind,b,m,o))
e8 = {t:sorted(a for a,tt,k,b,m,o in edges if k=='e8' and tt==t)
      for t in (0x5bda40,0x5bdf70,0x692290,0x6cfe20,0x5bda41)}
chk('e8_edges_writers', e8, {0x5bda40:[0x40d195],0x5bdf70:[0x67e870],
    0x692290:[0x5bda43],0x6cfe20:[0x692293],0x5bda41:[]})
chk('three_distinct_writer_callers',
    len({e8[t][0] for t in (0x5bda40,0x5bdf70,0x692290) if e8[t]}), 3)
D = [(hex(a),b.hex(),m,o,hex(t),k) for a,t,k,b,m,o in edges if t in (0x6d1770,0x6d17b1)]
chk('dispatch_decoded_edges', D,
    [('0x6d1779','7536','jne','0x6d17b1','0x6d17b1','7x')])
for k in ('e8','e9','eb'):
    chk('dispatch_'+k+'_zero', sum(1 for a,t,kk,b,m,o in edges if kk==k and t in (0x6d1770,0x6d17b1)), 0)
chk('dispatch_fake_zero', sum(1 for a,t,k,b,m,o in edges if t==0x6d1771), 0)
for a in (0x5bda68,0x5be0b4,0x6922cb):
    j = idx[a]-1
    calls = [x for x in range(max(0,j-16),j+1) if rows[x][2]=='call' and len(rows[x][1])==5 and rows[x][1][0]==0xe8]
    src = calls[-1]
    cb = rows[src][1]
    tgt = rows[src][0]+5+int.from_bytes(cb[1:],'little',signed=True)
    chk('nearest_call_'+hex(a), (hex(rows[src][0]),hex(tgt)),
        {0x5bda68:('0x5bda43','0x692290'),0x5be0b4:('0x5be0a8','0x5be9b0'),
         0x6922cb:('0x692293','0x6cfe20')}[a])

tok = defaultdict(int)
for a,b,m,o in rows:
    for tt in o.replace('[',' ').replace(']',' ').replace(',',' ').split():
        if tt.lower().startswith('0x'):
            try: tok[int(tt,16)] += 1
            except ValueError: pass
chk('token_vt', tuple(tok[v] for v in (0x7e195c,0x7edfac,0x7f108c)), (4,2,1))
chk('token_fakes', (tok[0x7e195d],tok[0x6d1771]), (0,0))
chk('fake_store_no_row', 0x5bda69 in idx, False)

pe = PE.read_bytes(); lf = struct.unpack_from('<I',pe,0x3c)[0]
ns = struct.unpack_from('<H',pe,lf+6)[0]; osz = struct.unpack_from('<H',pe,lf+20)[0]
base = struct.unpack_from('<I',pe,lf+24+28)[0]; secs=[]
for i in range(ns):
    o = lf+24+osz+i*40
    vs,va,rs,pr = struct.unpack_from('<IIII',pe,o+8)
    secs.append((base+va,vs,pr))
def readva(va,n=16):
    for sva,vs,pr in secs:
        if sva<=va<sva+vs: return pe[pr+va-sva:pr+va-sva+n].hex()
    return ''
anchors = {hex(v):readva(v) for v in (0x5bda68,0x5be0b4,0x6922cb,0x6d1779,0x6d17ae)}
chk('pe_anchors', anchors,
    {'0x5bda68':'c786185500005c197e008bc65ec39090',
     '0x5be0b4':'c785185500005c197e008d9da8150000',
     '0x6922cb':'c786185500008c107f008bc65ec39090',
     '0x6d1779':'7536a11cccb0008b048578cbb00085c0',
     '0x6d17ae':'c208003dc811000075378b0d1cccb000'})
origins = {}
for a in (0x5bda68,0x5be0b4,0x6922cb):
    bs = bF[a][0]; org = None
    for j in range(idx[a],idx[bs]-1,-1):
        aa,bb,mm,oo = rows[j]
        if mm=='mov' and oo in ('esi, ecx','ebp, ecx'): org=(hex(aa),oo); break
    origins[hex(a)] = org
chk('base_origins', origins,
    {'0x5bda68':('0x5bda41','esi, ecx'),'0x5be0b4':('0x5bdf75','ebp, ecx'),
     '0x6922cb':('0x692291','esi, ecx')})
chk('jne_source_bodyF', bF[0x6d1779], bF[0x6d1770])
chk('jne_target_bodyF', bF[0x6d17b1][0], 0x6d17b1)
chk('jne_cross_body', bF[0x6d1779][0] != bF[0x6d17b1][0], True)
chk('fallthrough_into_6d17b1_suppressed', rows[idx[0x6d17b1]-1][2], 'ret')

print('R297AO LEAD RULE D FINAL')
for n,ok,g,e in LOG: print(('PASS' if ok else 'FAIL'), n, '' if ok else ('got='+repr(g)+' exp='+repr(e)))
print('TOTAL',len(LOG),'PASS',sum(1 for x in LOG if x[1]),'FAIL',sum(1 for x in LOG if not x[1]))
print('store_info',store_info)
print('base_origins',origins)
