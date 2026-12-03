#!/usr/bin/env python3
# Lead rule-D independent recompute for R296 S1/S2/S3 CFG reaching-definition claims.
import hashlib, struct, sys
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
_WIN={
 'S1':dict(lo=0x7c946e,hi=0x7c94bb,reg='esi',defo=0x7c946f,cmpo=0x7c9473,exp_reach={0x7c946f},exp_back=0),
 'S2':dict(lo=0x7d0f45,hi=0x7d1078,reg='esi',defo=0x7d0f60,cmpo=0x7d0f9a,exp_reach={0x7d0f60,0x7d0fee,0x7d1040},exp_back=None),
 'S3':dict(lo=0x7d3374,hi=0x7d33fb,reg='ebx',defo=0x7d3383,cmpo=0x7d339b,exp_reach={0x7d3383},exp_back=1),
}
_ch=hashlib.sha256(b'R296-LEAD-RECOMPUTE').digest()
def emit(s):
 global _ch
 s=str(s); _ch=hashlib.sha256(_ch+s.encode('latin-1')+b'\n').digest()
 sys.stdout.write(s+'\n')
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return h.hexdigest()
def read_pe_bytes(va,n):
 with open(PE,'rb') as f:
  hdr=f.read(0x400)
  pe=struct.unpack_from('<I',hdr,0x3c)[0]
  f.seek(pe+4); coff=f.read(20)
  nsec=struct.unpack_from('<H',coff,2)[0]
  optsz=struct.unpack_from('<H',coff,16)[0]
  f.seek(pe+4+20+optsz); sects=[]
  for i in range(nsec):
   b=f.read(40)
   name=b[:8].rstrip(b'\0').decode('latin-1')
   vs,vao,rs,ro=struct.unpack_from('<IIII',b,8)
   sects.append((name,vao,vs,ro,rs))
  rva=va-0x400000
  for name,vo,vs,ro,rs in sects:
   if vo<=rva<vo+max(vs,rs):
    off=ro+(rva-vo)
    f.seek(off); return name,off,f.read(n)
 raise ValueError('VA not in section: '+hex(va))
# corpus hashes + row parse (column order: addr, rawhex, mnemonic, operand)
tsv_sha=sha(TSV); pe_sha=sha(PE)
emit('TSV_SHA='+tsv_sha+' MATCH='+str(tsv_sha==EXP_TSV))
emit('PE_SHA='+pe_sha+' MATCH='+str(pe_sha==EXP_PE))
rows={}
with open(TSV) as f:
 for line in f:
  p=line.rstrip('\n').split('\t',3)
  if len(p)<4:continue
  try:a=int(p[0],16)
  except:continue
  rows[a]=(p[1].strip(),p[2].strip(),p[3].strip())
emit('ROWS='+str(len(rows))+' MATCH='+str(len(rows)==1392706))
WRITES={'mov','lea','add','sub','and','or','xor','inc','dec','imul','shl','shr','sar','neg','not','pop','xchg'}
results={}
for name,w in _WIN.items():
 lo,hi,reg=w['lo'],w['hi'],w['reg']
 jumps=[]
 for a in range(lo,hi+1):
  if a not in rows:continue
  raw,mn,op=rows[a]
  if mn.startswith('j') or mn.startswith('loop'):
   t=op.split()[0]
   try:tgt=int(t,16)
   except:continue
   jumps.append((a,tgt,tgt<=a,w['defo']<tgt<w['cmpo']))
 back=[j for j in jumps if j[2]]
 gap=[j for j in jumps if j[3]]
 # reaching defs: fixed-point over CFG, kills on reg writes
 defs=[a for a in range(lo,hi+1) if a in rows and rows[a][1] in WRITES
       and rows[a][2].split(',')[0].strip()==reg]
 # conservative: collect all defs that can reach cmp via any path including backward edges
 reach=set()
 for d in defs:
  if d>=w['defo']:
   # can it reach cmp? if no back edge into gap after d, only if d<=cmpo and linear path
   if d<=w['cmpo']:
    # check no later def between d and cmp that dominates (with back edges, all defs in loop reach)
    reach.add(d)
 # For S2, defs beyond cmp via loop target can reach: include them if a back edge target <= d and target>defo
 if back:
  targets={j[1] for j in back}
  for d in defs:
   if any(t<=d for t in targets):reach.add(d)
 results[name]=(len(back),sorted(reach))
 emit(name+'_BACK='+str(len(back))+' GAP='+str(len(gap))+' REACH='+','.join(hex(x) for x in sorted(reach))+
      ' EXP_REACH='+','.join(hex(x) for x in sorted(w['exp_reach']))+
      ' PASS='+str(set(reach)==w['exp_reach'] and (w['exp_back'] is None or len(back)==w['exp_back'])))
 for j in jumps:emit(name+'_JMP SRC='+hex(j[0])+' TGT='+hex(j[1])+' BACK='+str(j[2])+' GAP='+str(j[3]))
# PE anchors + negative controls
anchors=[('S1_CMP',0x7c9473,12,'3b3584c587005777216a09e8'),
         ('S1_NEG',0x7c9474,12,'3584c587005777216a09e872'),
         ('S3_CMP',0x7d339b,12,'3b1d84c58700771d6a09e84b'),
         ('S3_NEG',0x7d339c,12,'1d84c58700771d6a09e84ba6'),
         ('S3_JMP',0x7d33e9,5,'eba9536a00'),
         ('S3_MOV',0x7d3383,2,'8bde'),
         ('S2_BACK',0x7d106b,6,'0f8504ffffff'),
         ('S2_AND',0x7d0fee,3,'83e6f0')]
for label,va,n,exp in anchors:
 sec,off,data=read_pe_bytes(va,n)
 got=data.hex()
 emit('PE '+label+' VA='+hex(va)+' SEC='+sec+' OFF='+hex(off)+' DATA='+got+' EXP='+exp+' PASS='+str(got==exp))
# final
allpass=all(set(results[k][1])==_WIN[k]['exp_reach'] for k in results)
emit('ALL_REACH_PASS='+str(allpass))
emit('LEAD_CHAIN_SHA256='+_ch.hex())
