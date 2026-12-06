#!/usr/bin/env python3
"""R391 lead-side field-by-field recomputation of the audit claim set.
Every value is recomputed from raw bytes. Subagent JSON is used only as claims.
"""
import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
data = (ROOT/'ra2bench/gamemd.exe').read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(str(ROOT/'ra2bench/gamemd.exe'))
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [dict(name=s.Name.rstrip(b'\0').decode(errors='replace'), va=s.VirtualAddress+IB,
             raw=s.PointerToRawData, rsz=s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for s in secs:
        if s['va']<=va and va+n<=s['va']+s['rsz']:
            o=s['raw']+va-s['va']; return data[o:o+n]
    return None
def ba(va,n):
    b=rd(va,n); return b.hex() if b else 'UNMAPPED'
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
checks=[]
def chk(name,ok,detail=''): checks.append(dict(name=name,ok=bool(ok),detail=str(detail)))

chk('sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
chk('imagebase',IB==0x400000,hex(IB))
chk('sections',[(s['name'],hex(s['va']),hex(s['raw']),hex(s['rsz'])) for s in secs][:3] ==
    [('.text','0x401000','0x1000','0x3e0000'),('.rdata','0x7e1000','0x3e1000','0x31000'),('.data','0x812000','0x412000','0x6c000')])

CLAIMS=[
 (0x7d5647,0x7d94c4,15992,'H2'),(0x7d2a9e,0x7d96a8,27653,'H2'),
 (0x7d3101,0x7d96a8,26018,'H2'),(0x7d7662,0x7d96a8,8257,'H2'),
 (0x7d2aac,0x7d9707,27734,'H2'),(0x7d3148,0x7d9707,26042,'H2'),
 (0x7d570c,0x7d9707,16374,'H2'),(0x7d7678,0x7d9707,8330,'H2'),
 (0x7d969a,0x7d9707,104,'H2')]
a=json.loads((ROOT/'_r391/carda/result.json').read_text())
for caller,target,dispv,verdict in CLAIMS:
    k=hex(caller)
    b=rd(caller,5)
    okb=b and b[0]==0xe8
    disp=struct.unpack('<i',b[1:5])[0] if okb else None
    computed=caller+5+disp if okb else None
    chk(f'A bytes5[{k}]',bool(b) and len(b)==5, b.hex() if b else None)
    chk(f'A disp[{k}]',disp==dispv,f'{disp} exp {dispv}')
    chk(f'A target[{k}]',computed==target,hex(computed) if computed else None)
    claimv=a['verdicts'].get(k,{}).get('verdict')
    chk(f'A verdict claim matches H2[{k}]',claimv==verdict,str(claimv))
    # independently confirm a terminator between caller and callee and push/mov before call
    win=rd(caller-64,320)
    ins=list(md.disasm(win,caller-64)) if win else []
    pre=[i for i in ins if i.address<caller and caller-i.address<=32 and i.mnemonic in ('push','mov')]
    lo,hi=sorted((caller,target))
    span=rd(lo,hi-lo+64)
    spins=list(md.disasm(span,lo)) if span else []
    term=[i for i in spins if i.mnemonic in ('ret','leave') and lo<i.address<hi]
    chk(f'A pre_call push/mov[{k}]',len(pre)>0,f'{len(pre)}')
    chk(f'A terminator between[{k}]',len(term)>0,[(hex(i.address),i.mnemonic,i.bytes.hex()) for i in term[:3]])

# Card B recomputation
needle=struct.pack('<I',0x87c2a4)
pos=0; offs=[]
while True:
    i=data.find(needle,pos)
    if i<0: break
    offs.append(i); pos=i+1
chk('B raw census count',len(offs)==4,[hex(x) for x in offs])
chk('B raw offsets',[hex(x) for x in offs]==['0x3d5f08','0x3d5f79','0x3d94f3','0x3d9576'],[hex(x) for x in offs])
for va in [0x7d5f06,0x7d5f77,0x7d94f1,0x7d9574]:
    b=rd(va,16); ins=list(md.disasm(b,va)) if b else []
    first=ins[0] if ins else None
    chk(f'B instr[{hex(va)}] cmp flag READ',
        first is not None and first.mnemonic=='cmp' and '0x87c2a4' in first.op_str,
        f'{(first.mnemonic,first.op_str,first.bytes.hex()) if first else None}')
    o=None
    for s in secs:
        if s['va']<=va and va+16<=s['va']+s['rsz']:
            o=s['raw']+va-s['va']; break
    chk(f'B rawoff=instr+2[{hex(va)}]',o is not None and o+2 in offs,hex(o+2) if o else None)
# full lite scan count + immediate loads
hits=[];loads=[]
t=next(s for s in secs if s['name']=='.text')
for base in range(t['va'],t['va']+t['rsz'],65536):
    n=min(65536,t['va']+t['rsz']-base); chunk=rd(base,n)
    if not chunk: continue
    for i in mdl.disasm(chunk,base):
        if '0x87c2a4' in i.op_str.lower():
            hits.append((hex(i.address),i.mnemonic,i.op_str))
            if i.mnemonic in ('mov','push'): loads.append((hex(i.address),i.bytes.hex(),i.op_str))
chk('B lite hits exactly 4',len(hits)==4,hits)
chk('B immediate loads zero',len(loads)==0,loads)
b=json.loads((ROOT/'_r391/cardb/result.json').read_text())
chk('B verdict claim H2',str(b.get('verdict',{}).get('hypothesis')).startswith('H2'),str(b.get('verdict'))[:100])

# negative controls including the honest jo exception
chk('neg deadbeef unmapped',rd(0xdeadbeef,1) is None)
chk('neg deadbeef raw 0',data.count(struct.pack('<I',0xdeadbeef))==0)
chk('neg flag+10000 raw 0',data.count(struct.pack('<I',0x87c2a4+0x10000))==0)
shifted=[]
for caller,_,_,_ in CLAIMS:
    v=caller+0x10000; bb=rd(v,2)
    if bb:
        ii=list(md.disasm(bb,v))
        if ii and ii[0].mnemonic in ('call','jmp','jo','jno','jb','jae','je','jne','jbe','ja','js','jns','jp','jnp','jl','jge','jle','jg'):
            shifted.append((hex(caller),hex(v),bb.hex(),ii[0].mnemonic,ii[0].op_str))
chk('neg only one shifted branch exception',len(shifted)==1,shifted)
chk('neg shifted exception is 0x7d2aac jo',shifted and shifted[0][0]=='0x7d2aac' and shifted[0][3]=='jo',shifted)

np=sum(1 for c in checks if c['ok'])
out=dict(round=391,kind='lead_audit_recompute',sha256=sha,checks=checks,
         pass_count=np,total=len(checks),all_pass=np==len(checks),shifted_branches=shifted,
         raw_hits=hits)
(ROOT/'_r391/lead/audit_subagents.json').write_text(json.dumps(out,indent=2,ensure_ascii=False))
print(f'LEAD AUDIT RECOMPUTE {np}/{len(checks)} PASS all_pass={out["all_pass"]}')
for c in checks:
    if not c['ok']: print('FAIL',c['name'],c['detail'][:200])
