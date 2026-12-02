import hashlib, re, sys
from pathlib import Path
root=Path('/home/t628/projects/ra2-campaign-forge')
exe=root/'ra2bench/gamemd.exe'; tsv=root/'_r281_lead/insn.tsv'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
P=[];F=[]
def chk(name,cond,detail=''):
    (P if cond else F).append(f'{name} | {detail}')
    print(('PASS' if cond else 'FAIL'),name,'|',detail)
exe_sha=sha(exe); chk('exe_sha',exe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',exe_sha)
lines=tsv.read_text(errors='replace').splitlines()
ins=[]
for ln in lines:
    p=ln.split('\t',3)
    if len(p)>=4: ins.append((int(p[0],16),p[1],p[2],p[3]))
chk('insn_count',len(ins)==1392706,str(len(ins)))
byva={v:(h,m,o) for v,h,m,o in ins}
alloc=[v for v,h,m,o in ins if m=='call' and o=='0x7c8e17']
chk('allocator_calls',len(alloc)==2832,str(len(alloc)))
ctor=[(v,h) for v,h,m,o in ins if m=='call' and re.search(r'0x58bdc0$',o)]
chk('ctor_callers_4',len(ctor)==4,','.join(hex(v) for v,_ in ctor))
chk('ctor_caller_set',{v for v,_ in ctor}=={0x578ea7,0x57a109,0x5856ff,0x585d4e},'')
# rel32 decode
for v,h in ctor:
    raw=bytes.fromhex(h)
    tgt=v+5+int.from_bytes(raw[1:5],'little',signed=True)
    chk(f'rel32_{v:x}',tgt==0x58bdc0,hex(tgt))
# size computation chain at four alloc sites
sites={0x578e8b:0x578e8b,0x57a0f1:0x57a0f1,0x5856e3:0x5856e3,0x585d32:0x585d32}
for site in sites:
    idx=next(i for i,(v,_,_,_) in enumerate(ins) if v==site)
    w=ins[max(0,idx-12):idx]
    seq=[(m,o) for _,_,m,o in w]
    has_dim=any(m=='mov' and '[0x89c2dc]' in o for m,o in seq)
    has_imul=any(m=='imul' for m,o in seq)
    has_lea=any(m=='lea' and 'esi*4' in o or m=='lea' and 'edi*4' in o for m,o in seq)
    has_shl=any(m=='shl' and ', 4' in o for m,o in seq)
    chk(f'size_chain_{site:x}',has_dim and has_imul and has_lea and has_shl,f'dim={has_dim} imul={has_imul} lea5={has_lea} shl4={has_shl}')
    dim_ok=any(m=='mov' and '[0x89c2dc]' in o for m,o in seq)
    lea_ok=any(m=='lea' and ('[esi + esi*4]' in o or '[edi + edi*4]' in o) for m,o in seq)
    shl_ok=any(m=='shl' and o.endswith(', 4') for m,o in seq)
    chk(f'a3_algebra_{site:x}',dim_ok and lea_ok and shl_ok,f'dim_addr=0x89c2dc={dim_ok} lea_x4={lea_ok} shl_imm4={shl_ok}')
# PE byte anchors
import pefile
pe=pefile.PE(str(exe),fast_load=True)
ib=pe.OPTIONAL_HEADER.ImageBase
txt=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
def rawva(va): return va-(ib+txt.VirtualAddress)+txt.PointerToRawData
data=exe.read_bytes()
anchors={0x58bdef:'894838',0x58be0e:'c6404a01',0x59e2ea:'8b4c1138',0x5f1966:'8b4e38',0x59e2f2:'8b4838',0x7c8e17:'6a01'}
for va,exp in anchors.items():
    got=data[rawva(va):rawva(va)+len(exp)//2].hex()
    tsv_h=byva.get(va,('', '', ''))[0]
    chk(f'anchor_{va:x}',got==exp and tsv_h.startswith(exp),f'pe={got} tsv={tsv_h}')
# A4 gap write scan in windows
for site,ctor in ((0x578e8b,0x578ea7),(0x57a0f1,0x57a109),(0x5856e3,0x5856ff),(0x585d32,0x585d4e)):
    win=[(v,m,o) for v,h,m,o in ins if site<v<ctor]
    gap=[(v,m,o) for v,m,o in win if re.search(r'\+ 0x(4|4c)\]',o) and m in ('mov','c7','or','and','add','sub','inc','dec')]
    chk(f'a4_gap_writes_{site:x}',len(gap)==0,f'window_insns={len(win)} gap_writes={len(gap)}')
# A4 heap flags: 0x7c94ab push 0, 0x7c94b3 call [0x7e1278]
chk('heapalloc_flags_zero',byva.get(0x7c94ab,('','',''))[2]=='0',byva.get(0x7c94ab,('','',''))[2])
chk('heapalloc_iat_call','0x7e1278' in byva.get(0x7c94b3,('','',''))[2],byva.get(0x7c94b3,('','',''))[2])
# B4 diff set 391..399
import ast
src=(root/'lead/next_re_20261117_r14/check_disc.py').read_text(errors='replace')
t=ast.parse(src)
floors=[ast.literal_eval(n.value) for n in t.body if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='C16_FLOORS'][0]
rc=(root/'lead/next_re_20261117_r14/R14_COMMON.md').read_text(errors='replace')
secids=[int(m.group(1)) for m in re.finditer(r'^##\s+2\.(\d+)\b',rc,re.M)]
diff=sorted(set(secids)-set(floors))
chk('b4_unpinned_diff_9',diff==list(range(391,400)),f'sections={len(secids)} floors={len(floors)} diff={diff}')
print(f'SUMMARY PASS={len(P)} FAIL={len(F)}')
sys.exit(0 if not F else 1)
