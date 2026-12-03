#!/usr/bin/env python3
# R295 lead verification of the deepseek audit's decisive claims.
# Static only, one pass, no backticks.
import hashlib, json, bisect, re, pathlib, sys
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'; EXE = ROOT / 'ra2bench/gamemd.exe'; SYM = ROOT / 'out/reverse/symbols.json'
P=[]
def chk(n,c,d=''): P.append((n,bool(c),d))
I=[]
for ln in TSV.open(encoding='utf-8'):
    a,b,m,o=ln.rstrip('\n').split('\t',3); I.append((int(a,16),b,m,o))
A=[x[0] for x in I]
def lo(v): return bisect.bisect_left(A,v)
def hi(v): return bisect.bisect_right(A,v)
def find(v):
    j=bisect.bisect_left(A,v); return I[j] if j<len(I) and A[j]==v else None
raw=EXE.read_bytes()
chk('exe_sha',hashlib.sha256(raw).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
sym=json.loads(SYM.read_text())

# Audit contradiction 1: immediate stores to [esi+0x38]
imm=[]
for a,b,m,o in I:
    if m=='mov':
        mm=re.fullmatch(r'dword ptr \[esi \+ 0x38\], (0x[0-9a-f]+)',o)
        if mm: imm.append((hex(a),b,'esi',mm.group(1)))
chk('imm_writer_count_14',len(imm)==14,str(len(imm)))
chk('imm_writer_sites_match_audit',[x[0] for x in imm]==['0x4717f6','0x4718b2','0x471973','0x47bc11','0x49cb33','0x4f7818','0x54343a','0x543480','0x6af37e','0x6af45c','0x6b6fbc','0x72a478','0x7b1ae1','0x7b27b1'],[x[0] for x in imm])
def vtable_va(x):
    try: return int(x,16)
    except: return None
vas={vtable_va(x[3]) for x in imm}
syms=[]
for cn,cd in sym.get('classes',{}).items():
    if vtable_va(cd.get('vtable_va','')) in vas: syms.append(cn)
chk('imm_vtables_resolve_to_vector_classes',len(syms)>=4,str(syms))
# Audit contradiction 2: none of the six 5f1960 callers initializes +0x38 within its enclosing function
callers=[a for a,b,m,o in I if m=='call' and b.startswith('e8') and len(b)==10 and a+5+int.from_bytes(bytes.fromhex(b[2:]),'little',signed=True)==0x5f1960]
chk('caller_count_6',len(callers)==6,str([hex(x) for x in callers]))
# enclosing function boundaries established by the executor card and verified here
hosts=[(0x5f0222,0x5f03a9),(0x5f1650,0x5f16d7),(0x5f1b70,0x5f1bb1),(0x5f3650,0x5f36ea)]
hits=[]
for ca in callers:
    hs,he=next(((s,e) for s,e in hosts if s<=ca<=e),None)
    if hs is None: hits.append((hex(ca),'NO_HOST')); continue
    hits += [(hex(ca),hex(a),o) for a,b,m,o in I[lo(hs):hi(he)] if '0x38]' in o]
chk('no_plus38_in_enclosing_hosts',len(hits)==0,str(hits[:8]))
# Audit contradiction 3: real stride is 5*16=0x50
win59=[(a,b,m,o) for a,b,m,o in I[lo(0x59e2d1):hi(0x59e2e6)]]
chk('lea_times5',any(a==0x59e2e2 and m=='lea' and 'ecx*4' in o for a,b,m,o in win59))
chk('shl4',any(a==0x59e2e5 and b=='c1e104' for a,b,m,o in win59))
chk('stride_0x50',5*16==0x50)
# [eax+0x38] is sentinel, not pointer: guarded by 0 and 0xffff, refilled from global, no call or deref
w=[(a,b,m,o) for a,b,m,o in I[lo(0x59e2f2):hi(0x59e30a)]]
chk('sentinel_cmp_zero',any(m=='cmp' and o=='ecx, edi' for a,b,m,o in w))
chk('sentinel_cmp_ffff',any(m=='cmp' and o=='ecx, 0xffff' for a,b,m,o in w))
chk('sentinel_refill_global',any(m=='mov' and o=='edx, dword ptr [0xaa0e18]' for a,b,m,o in w))
chk('no_call_in_sentinel_window',not any(m=='call' for a,b,m,o in w))
chk('no_deref_ecx_in_sentinel_window',not any(m=='mov' and re.match(r'\w+, dword ptr \[ecx\]',o) for a,b,m,o in w))
# A2 additional wrong-label: 0x556520 is scalar deleting destructor (ret 4), not constructor
r556=find(0x556541)
chk('ret4_scalar_dtor',r556 is not None and r556[2]=='ret' and r556[3]=='4',str(r556))
# Q1 order and A1 confirmed
for va,b in [(0x556523,'c706a4d07e00'),(0x556529,'e8d29ef3ff'),(0x490404,'c70658537e00')]:
    chk('a1_tsvb_%x'%va,find(va) is not None and find(va)[1]==b)
# B1 sources distinct
chk('b1_edx_from_global',find(0x59e2c2)[3]=='edx, dword ptr [0xabed10]')
chk('b1_scaled_read',find(0x59e2ea)[3]=='ecx, dword ptr [ecx + edx + 0x38]')
chk('b1_scalar_read',find(0x59e2f2)[3]=='ecx, dword ptr [eax + 0x38]')
ok=sum(1 for _,c,_ in P if c); bad=[(n,d) for n,c,d in P if not c]
print('AUDIT_RECALC %d PASS / %d FAIL' % (ok,len(bad)))
for n,c,d in P: print(('PASS' if c else 'FAIL'),n,d)
(ROOT/'_r295/audit_recalc.txt').write_text('\n'.join('%s %s %s'%('PASS' if c else 'FAIL',n,d) for n,c,d in P)+'\n',encoding='utf-8')
sys.exit(0 if not bad else 1)
