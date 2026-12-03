import hashlib, re, struct, sys
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'; BIN=ROOT/'ra2bench/gamemd.exe'
rows=[]
with TSV.open(encoding='utf-8',errors='replace') as f:
 for line in f:
  a,b,m,o=line.rstrip('\n').split('\t',3)
  rows.append((int(a,16),a,b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
bin_bytes=BIN.read_bytes()
checks=[]
def ck(name,cond,detail=''):
 checks.append((name,bool(cond),detail))
def dword(a):
 off=a-0x400000
 return struct.unpack_from('<I',bin_bytes,off)[0]
def e8_targets(target):
 out=[]
 for i,r in enumerate(rows):
  a,aa,b,m,o=r
  if m=='call' and b.startswith('e8') and len(b)==10:
   rel=struct.unpack('<i',bytes.fromhex(b[2:]))[0]
   if a+5+rel==target: out.append((i,a,aa,b,m,o))
 return out
ck('tsv_sha',hashlib.sha256(TSV.read_bytes()).hexdigest().startswith('3677ef4c1fca8792'))
ck('bin_sha',hashlib.sha256(bin_bytes).hexdigest().startswith('73201cc021497c95'))
ck('row_count',len(rows)==1392706,str(len(rows)))
anchors={0x5d5f62:'e8892a0000',0x5d79f0:'e8fb0f0000',0x5d5b28:'c705a0fdab0040ed7e00',0x5d5b3f:'e8f92f1f00',0x5d86d9:'c7460400000000',0x5d86eb:'c70640ed7e00',0x5d8704:'e80e071f00',0x5d8713:'c70620ed7e00',0x5d8719:'c746140a000000',0x5d8720:'c7461000000000',0x5d872a:'c20800'}
for a,b in anchors.items():
 i=idx.get(a)
 ck(f'anchor_{a:x}',i is not None and rows[i][2]==b,rows[i][2] if i is not None else 'missing')
 ck(f'pe_{a:x}',bin_bytes[a-0x400000:a-0x400000+len(b)//2].hex()==b)
call_89f0=e8_targets(0x5d89f0)
call_8a25=e8_targets(0x5d8a25)
call_86d0=e8_targets(0x5d86d0)
ck('call_5d89f0_count6',len(call_89f0)==6,','.join(hex(x[1]) for x in call_89f0))
ck('call_5d89f0_positive',{0x5d5f62,0x5d79f0}.issubset({x[1] for x in call_89f0}))
ck('call_5d8a25_zero',len(call_8a25)==0,str(len(call_8a25)))
ck('call_5d86d0_one',len(call_86d0)==1 and call_86d0[0][1]==0x5d7d08,str([hex(x[1]) for x in call_86d0]))
def window(lo,hi): return [r for r in rows if lo<=r[0]<hi]
def hdr_refs(rs):
 out=[]
 for r in rs:
  a,aa,b,m,o=r
  for h in (0xabfda0,0xabfda4,0xabfdb0,0xabfdb4):
   hs=hex(h)[2:]
   if hs in o.lower() or hs in b.lower():
    kind='unknown'
    full='dword ptr [0x'+hs+']'
    pre='dword ptr [0x'+hs+' + '
    if m in ('mov','inc','dec','add','sub','and','or','xor') and (full in o or pre in o):
     kind='write' if o.lower().startswith(('mov '+full,'mov '+pre,'inc '+full,'dec '+full,'add '+full,'sub '+full,'and '+full,'or '+full,'xor '+full)) else 'read'
    elif f'mov ecx, 0x{hs}' in o or f'lea ecx, [0x{hs}' in o: kind='addr_load'
    out.append((a,aa,b,m,o,h,kind))
 return out
hostA=window(0x5d5f30,0x5d6048)
hostB=window(0x5d7590,0x5d7a00)
refsA=hdr_refs(hostA); refsB=hdr_refs(hostB)
ck('hostA_window',len(hostA)>0,str(len(hostA)))
ck('hostB_window',len(hostB)>0,str(len(hostB)))
print('HOST_A_HEADER_REFS',len(refsA))
for x in refsA: print('A',*x[1:])
print('HOST_B_HEADER_REFS',len(refsB))
for x in refsB: print('B',*x[1:])
body=window(0x5d86d0,0x5d872b)
ck('body_86d0_count',len(body)==27,str(len(body)))
post=[r for r in body if 0x5d8709<=r[0]<0x5d872a]
uses=[r for r in post if re.search(r'\beax\b',r[4],re.I)]
print('INIT_POST_CALL_EAX_USES',len(uses))
for r in uses: print('EAX',r[1],r[2],r[3],r[4])
wb=[r for r in uses if re.search(r'^dword ptr \[esi \+ 4\], eax$',r[4],re.I)]
ck('eax_writeback_items',len(wb)==1 and wb[0][0]==0x5d870c,str([hex(r[0]) for r in wb]))
writes_10=[r for r in body if re.search(r'\[esi\s*\+\s*0x10\]',r[4],re.I)]
writes_14=[r for r in body if re.search(r'\[esi\s*\+\s*0x14\]',r[4],re.I)]
ck('init_writes_14',len(writes_14)==1 and writes_14[0][0]==0x5d8719)
ck('init_writes_10',len(writes_10)==1 and writes_10[0][0]==0x5d8720)
setd=window(0x5d8730,0x5d87e0)
setb=window(0x5d8590,0x5d8640)
print('SETTER_D_10_14')
for r in setd:
 if re.search(r'\[esi\s*\+\s*0x(10|14)\]',r[4],re.I): print('D',r[1],r[2],r[3],r[4])
print('SETTER_B_10_14')
for r in setb:
 if re.search(r'\[esi\s*\+\s*0x(10|14)\]',r[4],re.I): print('B',r[1],r[2],r[3],r[4])
cross=[]
for r in rows:
 if not (0x5d5000<=r[0]<0x5d9000): continue
 if not re.search(r'\bmov\b',r[3],re.I): continue
 if re.search(r'\[(esi|eax)\s*\+\s*0x(10|14)\]',r[4],re.I): cross.append(r)
ck('cross_nonempty',len(cross)>0,str(len(cross)))
print('CROSS_10_14_COUNT',len(cross))
for r in cross[:40]: print('CROSS',r[1],r[2],r[3],r[4])
vt1=dword(0x7eed28); vt2=dword(0x7eed48)
ck('vt_slot2_derived',vt1==0x5d8730,hex(vt1))
ck('vt_slot2_base',vt2==0x5d8590,hex(vt2))
print('CHECKS',sum(1 for _,c,_ in checks if c),'/',len(checks))
for n,c,d in checks:
 print(('PASS' if c else 'FAIL'),n,d)
