#!/usr/bin/env python3
# R339 lead rule-D recompute. One shot: hashes, refs, direct calls, writer bytes, c4 ops, controls.
import hashlib, pefile
CORPUS='_r281_lead/insn.tsv'; PE='ra2bench/gamemd.exe'
ok=[]; fail=[]
def check(name, got, exp):
    (ok if got==exp else fail).append((name,got,exp)); print(('PASS' if got==exp else 'FAIL'),name,'got=',got,'exp=',exp)
h=lambda p: hashlib.sha256(open(p,'rb').read()).hexdigest()
check('tsv_sha',h(CORPUS),'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
check('pe_sha',h(PE),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
raw=open(CORPUS,'rb').read(); rows=[]
for i,l in enumerate(raw.split(b'\n'),1):
    if not l: continue
    p=l.split(b'\t')
    if len(p)<3: continue
    try: a=int(p[0],16)
    except ValueError: continue
    rows.append((i,a,p[1],p[2],p[3] if len(p)>3 else b''))
by={r[1]:r for r in rows}
check('line_count',len(rows),1392706)
refs=[r for r in rows if b'0xb78b9c' in b' '.join(r[2:])]
check('b78b9c_refs',len(refs),17)
check('b78b9c_writers',[hex(r[1]) for r in refs if r[3]==b'mov'],['0x7cf6ca'])
def dcalls(t): return [(hex(r[1]),r[2].decode()) for r in rows if r[3]==b'call' and r[4].startswith(b'0x') and int(r[4][2:],16)==t]
check('call_0x7cf6b1',dcalls(0x7cf6b1),[('0x7cd868','e8441e0000')])
check('call_0x7cfb13_count',len(dcalls(0x7cfb13)),3)
check('call_0x7cfb13',dcalls(0x7cfb13),[('0x7c9484','e88a660000'),('0x7d0fb6','e858ebffff'),('0x7d33ab','e863c7ffff')])
check('call_0x7cfbdf',dcalls(0x7cfbdf),[])
check('call_0x7cf79c',dcalls(0x7cf79c),[])
check('call_0x7d02be',dcalls(0x7d02be),[])
check('heapcreate_iat_call',[(hex(r[1]),r[2].decode()) for r in rows if r[2]==b'ff1598127e00'],[('0x7cf6c2','ff1598127e00')])
for a,(ln,bs,m,op) in [(0x7cf7a3,(1368082,'8325948bb70000','and','dword ptr [0xb78b94], 0')),
                       (0x7cfebc,(1368687,'ff05948bb700','inc','dword ptr [0xb78b94]')),
                       (0x7d0381,(1369088,'ff0d948bb700','dec','dword ptr [0xb78b94]'))]:
    r=by[a]; check('writer_'+hex(a),(r[0],r[2].decode(),r[3].decode(),r[4].decode()),(ln,bs,m,op))
def c4(lo,hi): return [hex(r[1]) for r in rows if lo<=r[1]<=hi and b'0xc4]' in r[4].lower()]
check('c4_dec1',c4(0x7cf7e7,0x7cfb12),['0x7cf881','0x7cf93f','0x7cf9f7','0x7cfa64'])
check('c4_dec2',c4(0x7d02be,0x7d038e),['0x7d030b'])
check('boundary_0x7cf79b',(by[0x7cf79b][2].decode(),by[0x7cf79b][3].decode()),('c3','ret'))
check('boundary_0x7d02bd',(by[0x7d02bd][2].decode(),by[0x7d02bd][3].decode()),('c3','ret'))
check('jne_0x7cf79c',[(hex(r[1]),r[2].decode()) for r in rows if r[3]==b'jne' and r[4]==b'0x7cf79c'],[('0x7cf799','7501')])
pe=pefile.PE(PE); s=[x for x in pe.sections if x.Name.rstrip(b'\0')==b'.text'][0]
check('text_va',hex(pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress),'0x401000')
check('text_raw',hex(s.PointerToRawData),'0x1000')
check('text_rawsize',hex(s.SizeOfRawData),'0x3e0000')
# negative control: section-relative text start must not contain writer encodings
d=s.get_data(0,16)
check('text_start_16',d.hex(),'4d5a90000300000004000000ffff0000')
check('neg_no_writer_in_text_start', b'8325948bb70000' in d or b'ff0d948bb700' in d, False)
for pat in (b'8325948bb70000',b'ff05948bb700',b'ff0d948bb700'):
    dec=[r for r in rows if r[2]==pat]; check('recon_'+pat.decode(),(raw.lower().count(pat),len(dec)),(len(dec),len(dec)))
print('TOTAL',len(ok),'PASS',len(fail),'FAIL')
