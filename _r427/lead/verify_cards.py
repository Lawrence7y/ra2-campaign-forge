#!/usr/bin/env python3
"""Main-session adversarial recompute of all three card claims. One-shot."""
import os,hashlib,struct,json,sys
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
BASE='/home/t628/projects/ra2-campaign-forge'
ex=open(os.path.join(BASE,'ra2bench/gamemd.exe'),'rb').read()
ib=0x400000
# sections via pefile
import pefile
pe=pefile.PE(data=ex)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+ib,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def off(va):
    for nm,v,vs,ptr,rs in secs:
        if v<=va<v+vs: return ptr+(va-v)
    raise ValueError(hex(va))
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis_range(start,end,detail=True):
    out=[]
    md.detail=detail
    for i in md.disasm(ex[off(start):off(end)],start): out.append(i)
    return out
P=[];F=[]
def ok(n,c,d=''):
    (P if c else F).append(n);print('PASS' if c else 'FAIL',n,d)
# --- Card A: 0x47ae10 body ---
A=dis_range(0x47ae10,0x47aef0)
ok('A insn count 82',len(A)==82,'len=%d'%len(A))
ok('A entry mov ebx,ecx @0x47ae1e',any(i.address==0x47ae1e and i.mnemonic=='mov' and i.op_str=='ebx, ecx' for i in A))
ok('A ret4 @0x47aeed',any(i.address==0x47aeed and i.mnemonic=='ret' and i.op_str=='4' for i in A))
edx_calls=[i for i in A if i.mnemonic=='call' and ('edx' in i.op_str or 'ebx' in i.op_str)]
ok('A edx/ebx indirect call exactly 1',len(edx_calls)==1,'%s'%[(hex(i.address),i.mnemonic,i.op_str) for i in edx_calls])
if edx_calls:
    c=edx_calls[0]
    ok('A call @0x47aee0 ff5204',c.address==0x47aee0 and ex[off(c.address):off(c.address)+3]==b'\xff\x52\x04','%x %s'%(c.address,c.op_str))
mov_edx=[i for i in A if i.mnemonic=='mov' and i.op_str.startswith('edx, dword ptr [ebx')]
ok('A mov edx,[ebx] @0x47aedc',any(i.address==0x47aedc for i in mov_edx),'%s'%[(hex(i.address),i.op_str) for i in mov_edx])
# ebx writes in body
ebx_w=[(hex(i.address),i.mnemonic,i.op_str) for i in A if i.mnemonic in ('mov','pop','lea','add','sub','xor') and i.op_str.split(',')[0].strip()=='ebx']
ok('A ebx writes only entry+pop',len(ebx_w)<=2,'%s'%ebx_w)
# --- Card B: 13 call sites, H3 sites, control ---
sites=[0x764a33,0x764daa,0x778756,0x778a3d,0x779740,0x779843,0x779950,0x779a53,0x779b63,0x779ca3,0x779de3,0x779f23,0x77a0f7]
# verify each is E8 rel32 to 0x47a9d0
ok('B 13 sites all E8 -> 0x47a9d0',all(ex[off(s)]==0xe8 and (s+5+struct.unpack_from('<i',ex,off(s)+1)[0])==0x47a9d0 for s in sites),
   'bad=%s'%[hex(s) for s in sites if not (ex[off(s)]==0xe8 and s+5+struct.unpack_from('<i',ex,off(s)+1)[0]==0x47a9d0)])
# positive/negative controls
ok('B pos 0x47a9e9 e8 call af10',ex[off(0x47a9e9)]==0xe8 and (0x47a9e9+5+struct.unpack_from('<i',ex,off(0x47a9e9)+1)[0])==0x47ae10)
ok('B neg 0x47a9d1 not e8',ex[off(0x47a9d1)]!=0xe8)
# --- Card C: table offsets + indirect calls ---
tab=[struct.unpack_from('<I',ex,off(0x7e1668+4*i))[0] for i in range(20)]
ok('C +0x40 = 0x65ca70',tab[16]==0x65ca70,'%x'%tab[16])
ok('C +8 = 0x47ae10',tab[2]==0x47ae10,'%x'%tab[2])
ok('C +0x40 not in E8-hit 13 set',tab[16] not in [tab[i] for i in [2,3,4,5,7,8,9,10,11,12,13,14,15]])
call40=[i for i in dis_range(0x47af22,0x47af2d) if i.mnemonic=='call' and i.address==0x47af2a]
ok('C call [eax+0x40] @0x47af2a',len(call40)==1 and call40[0].op_str=='dword ptr [eax + 0x40]','%s'%[(i.mnemonic,i.op_str) for i in call40])
call08=[i for i in dis_range(0x47af3d,0x47af45) if i.mnemonic=='call' and i.address==0x47af42]
ok('C call [edx+8] @0x47af42',len(call08)==1 and call08[0].op_str=='dword ptr [edx + 8]','%s'%[(i.mnemonic,i.op_str) for i in call08])
# bases from [esi]/[ecx]
b22=[i for i in dis_range(0x47af1e,0x47af2b) if i.address==0x47af22]
ok('C base @0x47af22 mov eax,[esi]',len(b22)==1 and b22[0].op_str=='eax, dword ptr [esi]','%s'%[(i.mnemonic,i.op_str) for i in b22])
b3d=[i for i in dis_range(0x47af39,0x47af43) if i.address==0x47af3d]
ok('C base @0x47af3d mov edx,[esi]',len(b3d)==1 and b3d[0].op_str=='edx, dword ptr [esi]','%s'%[(i.mnemonic,i.op_str) for i in b3d])
# --- evidence files exist non-empty ---
for c in 'ABC':
    p=os.path.join(BASE,'_r427/S427-R427-%s/EVIDENCE.md'%c)
    ok('%s EVIDENCE.md exists'%c,os.path.isfile(p) and os.path.getsize(p)>1000,'%d'%os.path.getsize(p))
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'pass':len(P),'fail':len(F),'failures':F},open(os.path.join(BASE,'_r427/lead/verify_cards.json'),'w'),indent=2)
sys.exit(1 if F else 0)
