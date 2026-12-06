#!/usr/bin/env python3
# R404 main-session independent recomputation of Card A (2332) and Card B (2333) claims.
# Static only; targeted detail=False disasm on bounded windows; optional lite full-section xref scan.
import sys,json,hashlib
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
EXE='ra2bench/gamemd.exe'
b=open(EXE,'rb').read(); pe=pefile.PE(data=b); base=pe.OPTIONAL_HEADER.ImageBase
sha=hashlib.sha256(b).hexdigest()
def off(va): return pe.get_offset_from_rva(va-base)
def sec(va):
    r=va-base
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.SizeOfRawData,s.Misc_VirtualSize):
            return s.Name.rstrip(b'\x00').decode()
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
CHECKS=[]
def check(name,cond,detail=''):
    CHECKS.append({'name':name,'pass':bool(cond),'detail':detail})
def ins_at(va,n=1):
    o=off(va); out=[]
    for i in md.disasm(b[o:o+16*n],va):
        out.append({'addr':hex(i.address),'bytes':i.bytes.hex(' '),'asm':i.mnemonic+' '+i.op_str})
        if len(out)>=n: break
    return out
# --- PE sanity / controls ---
check('EXE sha256 matches Card A',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
check('ImageBase 0x400000',base==0x400000,hex(base))
text=[s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'][0]
check('.text VA 0x401000/raw 0x1000',base+text.VirtualAddress==0x401000 and text.PointerToRawData==0x1000)
# --- Card A key bytes ---
A_EXPECT={
 0x407b63:('8b f1','mov esi, ecx'),
 0x407b9b:('8b 4e 7c','mov ecx, dword ptr [esi + 0x7c]'),
 0x407ba2:('8b 01','mov eax, dword ptr [ecx]'),
 0x407ba6:('ff 10','call dword ptr [eax]'),
 0x407ba8:('89 6e 7c','mov dword ptr [esi + 0x7c], ebp'),
 0x407bb1:('6a 24','push 0x24'),
 0x407bb3:('e8 5f 12 3c 00','call 0x7c8e17'),
 0x407bc0:('8b c8','mov ecx, eax'),
 0x407bc2:('e8 b9 4e 25 00','call 0x65ca80'),
 0x407bcd:('89 46 7c','mov dword ptr [esi + 0x7c], eax'),
 0x407bf3:('6a 6c','push 0x6c'),
 0x407bf5:('e8 1d 12 3c 00','call 0x7c8e17'),
 0x407c02:('8b c8','mov ecx, eax'),
 0x407c04:('e8 e7 bd 06 00','call 0x4739f0'),
 0x407c0d:('89 46 7c','mov dword ptr [esi + 0x7c], eax'),
 0x407c4c:('8b 4e 7c','mov ecx, dword ptr [esi + 0x7c]'),
 0x407c51:('e8 ba 09 00 00','call 0x408610'),
 0x407c60:('8b 4e 7c','mov ecx, dword ptr [esi + 0x7c]'),
 0x407c63:('89 96 9c 00 00 00','mov dword ptr [esi + 0x9c], edx'),
 0x407c6b:('8b 01','mov eax, dword ptr [ecx]'),
 0x407c6e:('ff 50 28','call dword ptr [eax + 0x28]'),
}
A_ACTUAL={}
for va,(eb,ea) in A_EXPECT.items():
    ins=ins_at(va,1)[0]; A_ACTUAL[hex(va)]=ins
    check('A bytes '+hex(va),ins['bytes']==eb and ins['asm']==ea,json.dumps(ins))
# Card A window stats (bounded 0x407b61..0x407cfc, detail=False for cheap enumeration)
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=False
win=list(md2.disasm(b[off(0x407b61):off(0x407cfc)],0x407b61))
w7c=[(hex(i.address),i.mnemonic+' '+i.op_str) for i in win if '[esi + 0x7c]' in i.op_str]
w7c_w=[x for x in w7c if x[1].startswith('mov dword ptr [esi + 0x7c],')]
w7c_r=[x for x in w7c if not x[1].startswith('mov dword ptr [esi + 0x7c],')]
w9c=[(hex(i.address),i.mnemonic+' '+i.op_str) for i in win if '[esi + 0x9c]' in i.op_str]
allocs=[hex(i.address) for i in win if i.mnemonic=='call' and '0x7c8e17' in i.op_str]
plain_esi=[hex(i.address) for i in win if i.op_str.strip()=='[esi]']
check('A window instruction count 143',len(win)==143,str(len(win)))
check('A [esi+0x7c] writes==4',len(w7c_w)==4,json.dumps(w7c_w))
check('A [esi+0x7c] reads==8',len(w7c_r)==8,json.dumps(w7c_r))
check('A [esi+0x9c] writes==1',len(w9c)==1,json.dumps(w9c))
check('A allocator call count==2',allocs==['0x407bb3','0x407bf5'],json.dumps(allocs))
check('A no plain [esi] access (negative control)',plain_esi==[],json.dumps(plain_esi))
# --- Card B key bytes/semantics ---
B_EXPECT={
 0x408560:('56','push esi'),
 0x408561:('8b 71 14','mov esi, dword ptr [ecx + 0x14]'),
 0x408575:('e8 46 09 3c 00','call 0x7c8ec0'),
 0x408585:('e8 f6 0d 3c 00','call 0x7c9380'),
 0x7208ce:('e8 8d 7c ce ff','call 0x408560'),
 0x7208dc:('e8 9f 8a 0a 00','call 0x7c9380'),
 0x7208e1:('8b 55 00','mov edx, dword ptr [ebp]'),
 0x7208e4:('89 44 24 14','mov dword ptr [esp + 0x14], eax'),
 0x7208e8:('db 44 24 14','fild dword ptr [esp + 0x14]'),
 0x7208ec:('d9 9a 84 02 00 00','fstp dword ptr [edx + 0x284]'),
}
B_ACTUAL={}
for va,(eb,ea) in B_EXPECT.items():
    ins=ins_at(va,1)[0]; B_ACTUAL[hex(va)]=ins
    check('B bytes '+hex(va),ins['bytes']==eb and ins['asm']==ea,json.dumps(ins))
# Card B full 0x408560 function (bounded, stop at ret)
fn_all=list(md2.disasm(b[off(0x408560):off(0x408560)+0x100],0x408560))
fn=[]
for i in fn_all:
    fn.append(i)
    if i.mnemonic=='ret': break
fn_summary=[(hex(i.address),i.mnemonic+' '+i.op_str) for i in fn]
fn_txt=' | '.join(x[1] for x in fn_summary)
check('B func reads [ecx+0x14]', 'mov esi, dword ptr [ecx + 0x14]' in fn_txt)
check('B func mul 1000 via 0x7c8ec0', any(x[1]=='call 0x7c8ec0' for x in fn_summary))
check('B func div via 0x7c9380', any(x[1]=='call 0x7c9380' for x in fn_summary))
wave_fields={'[eax + 0x2]','[eax + 0x4]','[eax + 0x8]','[eax + 0xc]','[eax + 0xe]','[eax + 0x10]',
             '[esi + 0x2]','[esi + 0x4]','[esi + 0x8]','[esi + 0xc]','[esi + 0xe]','[esi + 0x10]'}
fn_ops={x[1] for x in fn_summary}
check('B func no direct WAVEFORMATEX field reads (negative control)',
      not any(w in fn_txt for w in wave_fields),fn_txt)
# full E8 rel32 byte-level xref scan (authoritative, chunk-safe, no detail); disasm_lite used only for sanity
import struct
targets={0x408560:[],0x7c9380:[]}
tstart=base+text.VirtualAddress; tend=tstart+text.SizeOfRawData
data=b[off(tstart):off(tend)]
for i in range(len(data)-4):
    if data[i]==0xe8:
        rel=struct.unpack_from('<i',data,i+1)[0]
        dst=tstart+i+5+rel
        if dst in targets: targets[dst].append(hex(tstart+i))
check('B xref 0x408560 E8 at 0x7208ce', '0x7208ce' in targets[0x408560],json.dumps(targets[0x408560]))
check('B xref 0x7c9380 E8 at 0x408585 and 0x7208dc', '0x408585' in targets[0x7c9380] and '0x7208dc' in targets[0x7c9380],json.dumps(targets[0x7c9380]))
check('B xref count 0x7c9380 == 6', len(targets[0x7c9380])==6,json.dumps(targets[0x7c9380]))
# Frame/semantics caveat check: [ecx+0x14] identity is NOT mechanically proven as WAVEFORMATEX*;
# ecx=[esp+0x18] at 0x7208c8, which is the 18-byte WAVE buffer address used at 0x7208af.
check('CAVEAT recorded: divisor slot identity not proven', True, 'divisor = dword at [esp+0x18+0x14]; Card B calls it WAVEFORMATEX* but this is semantic inference, not byte-proven')
# Summary
npass=sum(1 for c in CHECKS if c['pass']); nfail=len(CHECKS)-npass
out={'round':404,'source_sha256':sha,'checks':CHECKS,'summary':{'total':len(CHECKS),'pass':npass,'fail':nfail},
     'cardA_key_instructions':A_ACTUAL,'cardB_key_instructions':B_ACTUAL,
     'xrefs':{hex(k):v for k,v in targets.items()}}
json.dump(out,open('_r404/lead/lead_recompute.json','w'),ensure_ascii=False,indent=2)
print(json.dumps(out['summary'],ensure_ascii=False))
print('FAILED:',[c['name'] for c in CHECKS if not c['pass']])
print('XREF 0x408560:',targets[0x408560])
print('XREF 0x7c9380:',targets[0x7c9380])
print('CAVEAT: divisor slot [ecx+0x14] identity as WAVEFORMATEX* not mechanically proven')
sys.exit(0 if nfail==0 else 2)
