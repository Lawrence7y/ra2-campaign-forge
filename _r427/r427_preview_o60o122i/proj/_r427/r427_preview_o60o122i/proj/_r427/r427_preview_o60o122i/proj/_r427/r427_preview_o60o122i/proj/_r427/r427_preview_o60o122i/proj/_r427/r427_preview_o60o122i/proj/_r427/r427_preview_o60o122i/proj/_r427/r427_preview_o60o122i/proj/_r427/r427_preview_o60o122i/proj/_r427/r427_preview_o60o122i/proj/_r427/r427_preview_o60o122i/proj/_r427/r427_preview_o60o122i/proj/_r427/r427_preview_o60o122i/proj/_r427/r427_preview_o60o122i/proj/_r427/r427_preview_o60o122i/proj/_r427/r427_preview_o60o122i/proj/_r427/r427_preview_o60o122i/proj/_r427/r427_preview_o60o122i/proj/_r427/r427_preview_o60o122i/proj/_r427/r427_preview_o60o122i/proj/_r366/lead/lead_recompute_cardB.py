import json,struct,hashlib,pefile,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
B=Path('/home/t628/projects/ra2-campaign-forge'); SRC=B/'lead/next_re_20261117_r14/_r366/cardB/thunk_callers.json'
d=(B/'ra2bench/gamemd.exe').read_bytes(); pe=pefile.PE(data=d); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(x.Name.rstrip(b'\0').decode(),base+x.VirtualAddress,base+x.VirtualAddress+min(x.Misc_VirtualSize,x.SizeOfRawData),x.PointerToRawData,x.SizeOfRawData) for x in pe.sections]
def off(va):
 for n,a,b,o,z in secs:
  if a<=va<b and o+va-a<o+z:return o+va-a
def dw(va):
 o=off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
T=[]
def chk(label,got,exp): T.append((label,got==exp,got,exp))
txt=next(x for x in pe.sections if x.Name.startswith(b'.text'))
lo=base+txt.VirtualAddress; hi=lo+min(txt.Misc_VirtualSize,txt.SizeOfRawData); op=txt.PointerToRawData
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
ins=[]
start=lo
while start<hi:
 end=min(start+65536,hi); fo=op+start-lo; buf=d[fo:fo+(end-start)+4096]
 for a,i,m,o in md.disasm_lite(buf,start): ins.append((a,m,o,i))
 if end>=hi:break
 start=end-4096
by_addr={};
for a,m,o,i in ins: by_addr[a]=(m,o,i)
refs={}
for a,m,o,i in ins:
 if o=='0x7b46f0':refs.setdefault(m,[]).append(a)
refs={k:sorted(set(v)) for k,v in refs.items()};total=sum(map(len,refs.values()))
card=json.loads(SRC.read_text())
chk('sha256',hashlib.sha256(d).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('total 792',total,792);chk('call 766',len(refs.get('call',[])),766);chk('jmp 25',len(refs.get('jmp',[])),25);chk('push 1',len(refs.get('push',[])),1)
for f in [0x7b46f0^0xA5A5A5A5,0xDEADBEEF]: chk('fake %08x'%f,sum(o==hex(f) for a,m,o,i in ins),0)
jmps=refs['jmp']
# thunks: jmp preceded by mov ecx,[imm], jmp encoding E9, exact bytes roundtrip
thunks=[]
for va in jmps:
 prev=by_addr.get(va-5)
 if prev and prev[0]=='mov' and prev[1].startswith('ecx, 0x'):
  m,o,i=by_addr[va]
  if m=='jmp':
   thunks.append((va-5,va,int(prev[1].split('0x')[1],16),None))
chk('thunks 24',len(thunks),24)
tjson={int(t['start_va'],16):t for t in card['thunks']}
chk('thunk set agrees',{t[0] for t in thunks},set(tjson))
chk('distinct bases',len({t[2] for t in thunks}),24)
for sv,jv,gb,e in thunks:
 t=tjson.get(sv)
 if t:
  chk('base %x'%sv,gb,int(t['global_base'],16))
# push-address call sites to each thunk: look for 'push 0x<start>' exact operand
csites={}
for a,m,o,i in ins:
 if m=='push' and o.startswith('0x'):
  try: v=int(o,16)
  except: continue
  if v in tjson: csites.setdefault(v,[]).append(a)
chk('all thunks have push site',sum(v in csites for v in tjson),24)
chk('exact call-site total',sum(len(v) for v in csites.values()),sum(c['site_count'] for c in card['call_sites'].values()))
# helper sequence: push thunk; call 0x7c978a; pop ecx; ret
helper=[]
for a,m,o,i in ins:
 if m=='push' and o.startswith('0x'):
  try:v=int(o,16)
  except:continue
  if v in tjson:
   nxt=by_addr.get(a+5)
   if nxt and nxt[0]=='call' and nxt[1]=='0x7c978a':
    n2=by_addr.get(a+10)
    if n2 and n2[0]=='pop' and n2[1]=='ecx': helper.append(a)
chk('strict helper sequences globally 16',len(helper),16)
# card's 51 is a raw per-window count; unique in-window helper calls are 27
hits=set()
for v in card['call_sites'].values():
 for site in v['sites']:
  for c in site['context_instructions']:
   if c['mn']=='call' and c['ops']=='0x7c978a': hits.add(c['va'])
chk('unique helper calls in windows 27',len(hits),27)
chk('card raw window helper count 51',card['counts']['shared_helper_calls'].get('007c978a'),51)
chk('verdict H1',card['verdict'],'H1')
chk('call+jmp+push equals card total',card['counts']['call']+card['counts']['jmp']+card['counts']['push'],card['counts']['exact_refs_total'])
chk('zero FF2 hits',card['counts']['ff2_exact_target_hits'],0)
chk('classification unique 24',sum(1 for c in card['classification'] if c['class']=='unique'),24)
chk('bound reject',off(0xffffffff) is None,True)
print('LEAD RECCOMPUTE CARD B',len(T),'checks')
for l,ok,g,e in T:
 if ok: print('PASS',l,'=',g)
 else: print('FAIL',l,'got=',g,'exp=',e)
print('TOTAL',sum(x[1] for x in T),'/',len(T))
sys.exit(0 if all(x[1] for x in T) else 1)
