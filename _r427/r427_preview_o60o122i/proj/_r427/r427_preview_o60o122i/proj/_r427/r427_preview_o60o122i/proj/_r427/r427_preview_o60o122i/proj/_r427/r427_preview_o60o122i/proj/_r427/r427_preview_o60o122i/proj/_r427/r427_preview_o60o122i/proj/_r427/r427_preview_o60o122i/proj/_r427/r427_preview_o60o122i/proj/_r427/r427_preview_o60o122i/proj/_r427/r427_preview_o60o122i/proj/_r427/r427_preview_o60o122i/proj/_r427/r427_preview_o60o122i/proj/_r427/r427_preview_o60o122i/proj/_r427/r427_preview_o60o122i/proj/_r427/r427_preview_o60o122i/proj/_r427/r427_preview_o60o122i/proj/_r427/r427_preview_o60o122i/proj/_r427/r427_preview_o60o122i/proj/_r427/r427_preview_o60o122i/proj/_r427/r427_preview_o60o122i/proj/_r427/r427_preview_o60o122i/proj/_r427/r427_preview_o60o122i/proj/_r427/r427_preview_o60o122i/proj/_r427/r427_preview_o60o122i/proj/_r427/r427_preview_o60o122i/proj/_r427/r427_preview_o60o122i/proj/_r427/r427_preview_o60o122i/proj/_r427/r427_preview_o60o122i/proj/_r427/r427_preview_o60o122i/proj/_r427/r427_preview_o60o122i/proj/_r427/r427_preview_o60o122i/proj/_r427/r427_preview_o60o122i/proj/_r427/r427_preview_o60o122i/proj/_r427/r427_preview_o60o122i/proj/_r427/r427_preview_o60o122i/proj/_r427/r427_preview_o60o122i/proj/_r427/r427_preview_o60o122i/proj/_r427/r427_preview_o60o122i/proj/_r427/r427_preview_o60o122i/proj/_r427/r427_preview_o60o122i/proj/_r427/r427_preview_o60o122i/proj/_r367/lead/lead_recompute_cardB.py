import json,struct,hashlib,pefile,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter
B=Path('/home/t628/projects/ra2-campaign-forge')
d=(B/'ra2bench/gamemd.exe').read_bytes();sp=B/'out/reverse/symbols.json'
s=json.loads(sp.read_text())
pe=pefile.PE(data=d);base=pe.OPTIONAL_HEADER.ImageBase
secs=[(x.Name.rstrip(b'\0').decode(),base+x.VirtualAddress,base+x.VirtualAddress+max(x.Misc_VirtualSize,x.SizeOfRawData),x.PointerToRawData,x.SizeOfRawData) for x in pe.sections]
def off(va):
 for n,a,b,o,z in secs:
  if a<=va<b and o+va-a<o+z:return o+va-a
def dw(va):
 o=off(va);return struct.unpack_from('<I',d,o)[0] if o is not None else None
T=[]
def chk(label,got,exp):T.append((label,got==exp,got,exp))
card=json.loads((B/'_r367/cardB/helper_7c978a.json').read_text())
chk('sha gamemd',hashlib.sha256(d).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('sha symbols',hashlib.sha256(sp.read_bytes()).hexdigest(),'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
chk('card verdict H1',card['verdict'],'H1')
chk('capstone version',card['versions']['capstone'],'5.0.7')
chk('pefile version',card['versions']['pefile'],'2024.8.26')
# full lite scan, chunks <=64KB with 4096 overlap (same convention as card)
txt=next(x for x in pe.sections if x.Name.startswith(b'.text'))
lo=base+txt.VirtualAddress;hi=lo+txt.SizeOfRawData;op=txt.PointerToRawData
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=False
probe=list(md.disasm_lite(b'\x90\xc3',lo))
chk('disasm_lite 4tuple',all(len(t)==4 for t in probe) and len(probe)>0,True)
by_addr={};ins=[]
start=lo;windows=0
pos=lo;CHUNK=65536;OVERLAP=4096;STEP=CHUNK-OVERLAP
while pos<hi:
 n=min(CHUNK,hi-pos);fo=op+pos-lo;buf=d[fo:fo+n]
 windows+=1
 for a,z,m,o in md.disasm_lite(buf,pos):
  if a not in by_addr:by_addr[a]=(m,o,z)
 if pos+n>=hi:break
 pos+=STEP
chk('lite windows',windows,67)
chk('decoded lite unique addr',len(by_addr),1052737)
refs={}
for a,(m,o,z) in by_addr.items():
 if o=='0x7b46f0':refs.setdefault(m,[]).append(a)
refs={k:sorted(set(v)) for k,v in refs.items()};total=sum(map(len,refs.values()))
chk('primitive total',total,792)
chk('primitive call',len(refs.get('call',[])),766)
chk('primitive jmp',len(refs.get('jmp',[])),25)
chk('primitive push',len(refs.get('push',[])),1)
for f in (0x7b46f0^0xA5A5A5A5,0xDEADBEEF):
 chk('fake %08x zero'%f,sum(o==hex(f) for m,o,z in by_addr.values()),0)
# thunks
jmps=refs['jmp'];thunks=[]
for va in jmps:
 prev=by_addr.get(va-5)
 if prev and prev[0]=='mov' and prev[1].startswith('ecx, 0x'):
  m,o,i=by_addr[va]
  if m=='jmp':thunks.append((va-5,va,int(prev[1].split('0x')[1],16)))
chk('thunks 24',len(thunks),24)
chk('distinct global bases',len({t[2] for t in thunks}),24)
# helper calls anywhere
hcalls=[a for a,(m,o,i) in by_addr.items() if m=='call' and o=='0x7c978a']
chk('helper calls all text',len(hcalls),280)
chk('card helper_calls_all matches',len(card['helper_calls_all']),280)
chk('card helper_calls set equals disk',{int(x['va'],16) for x in card['helper_calls_all']},set(hcalls))
# card in-window unique calls
chk('in-window unique calls',len(card['in_window_unique_helper_calls']),27)
# strict sequences: push thunk; call helper; pop ecx; ret
tstarts={t[0] for t in thunks}|{t[1] for t in thunks}
strict=[]
for a,(m,o,z) in by_addr.items():
 if m=='push' and o.startswith('0x'):
  v=int(o,16)
  # pushed value must be a thunk start (mov ecx,global VA)
  if v not in {t[0] for t in thunks}:continue
  n1=by_addr.get(a+5);n2=by_addr.get(a+10);n3=by_addr.get(a+11)
  if n1 and n1[0]=='call' and n1[1]=='0x7c978a' and n2 and n2[0]=='pop' and n2[1]=='ecx' and n3 and n3[0]=='ret':
   strict.append((a,v))
chk('strict sequences',len(strict),16)
chk('card strict sequences',len(card['strict_sequences']),16)
chk('card strict pushes agree',{int(x['thunk_va'],16) for x in card['strict_sequences']},{v for a,v in strict})
# helper body decode and roundtrip
entry=0x7c978a;eo=off(entry)
chk('helper entry mapped',eo is not None,True)
rawwin=d[eo:eo+256]
chk('helper window hex',rawwin.hex(),card['helper']['window_256_bytes_hex'])
md2=Cs(CS_ARCH_X86,CS_MODE_32);md2.detail=True
body=[(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str) for ins in md2.disasm(rawwin,entry)]
chk('helper body instruction count',len(body),len(card['helper']['body']))
mis=0
for j,c in enumerate(card['helper']['body']):
 a,ih,m,o=body[j]
 if c['va']!=a or c['mn']!=m or c['ops']!=o or c['bytes']!=ih:mis+=1
chk('helper body mismatches',mis,0)
chk('helper indirect calls',len(card['helper']['indirect_calls']),1)
chk('helper stack refs',len(card['helper']['stack_refs']),10)
# strict epilogue check: all ret
rets=Counter(x['ret_mn'] for x in card['strict_sequences'])
chk('all strict epilogues ret',set(rets.keys()),{'ret'})
chk('all strict targets helper',{x['target'] for x in card['strict_sequences']},{'007c978a'})
# sites boundaries
chk('sites count',len(card['sites']),43)
chk('all boundaries found',sum(bool(x['boundary'] and not x['boundary']['ambiguous']) for x in card['sites']),43)
cc=Counter(x['class'] for x in card['sites'])
chk('class unique',cc['unique'],32)
chk('class shared',cc['shared'],8)
chk('class inconclusive',cc['inconclusive'],3)
chk('class sum',sum(cc.values()),43)
# boundary window roundtrip check
bm=0
for x in card['sites']:
 b=x['boundary'];va=int(b['boundary_start_va'],16);o=off(va)
 if o is None or d[o:o+32].hex()!=b['start_bytes32']:bm+=1
chk('boundary window mismatches',bm,0)
# no vfunc/vtable resolved
chk('crosscheck all unresolved',all(not x['crosscheck']['resolved'] for x in card['sites']),True)
# selftests
chk('all selftests pass',all(card['selftests'].values()),True)
# PE rejection
chk('mapping rejection past image',off(base+pe.OPTIONAL_HEADER.SizeOfImage+16) is None,True)
print('LEAD RECOMPUTE CARD B R367')
for label,ok,got,exp in T:print(('PASS' if ok else 'FAIL'),label,'got=',got,'exp=',exp)
print('TOTAL',sum(x[1] for x in T),'/',len(T))
sys.exit(0 if all(x[1] for x in T) else 1)
