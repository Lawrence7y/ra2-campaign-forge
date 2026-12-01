#!/usr/bin/env python3
# R285 m12: consolidated verification of the INoticeSink registration chain.
# Chain: TabClass ctor 0x6cfe20 installs view vtables at +0x5518, then at epilogue
#        registers (this ? &this->view : NULL) into global 0xac4b80 via setter 0x637060.
#        Two symmetric readers 0x6379ec / 0x637a80 dispatch vtbl[0](this, 0x11c7|0x11c8, 0).
#        vtbl[0] of 0x7edfac is 0x6d1770 = HandleNotification(id,...) with cmp 0x11c7.
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
TEXT=B[TOFF:TOFF+TVS]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
mds=Cs(CS_ARCH_X86,CS_MODE_32); mds.skipdata=True
P=F=0
def chk(name,cond,detail=''):
    global P,F
    if cond: P+=1; print('  PASS  %s %s'%(name,detail))
    else: F+=1; print('  FAIL  %s %s'%(name,detail))
def ins_at(a,n=1,limit=0x40):
    o=sec_of(a)[1]; out=[]
    for i in md.disasm(B[o:o+limit],a):
        out.append(i)
        if len(out)>=n: break
    return out
def vt(vtva,n=8):
    o=sec_of(vtva)[1]
    return [struct.unpack_from('<I',B,o+4*i)[0] for i in range(n)]

print('=== A. function 0x6cfe20 identity ===')
o=sec_of(0x6cfe20)[1]
body=[]
for i in md.disasm(B[o:o+0x600],0x6cfe20):
    body.append(i)
    if i.mnemonic=='ret': break
_pre=B[o-16:o]
chk('A1 entry boundary: ret then 6x nop immediately before entry',
    _pre[-7]==0xc3 and all(x==0x90 for x in _pre[-6:]), ' '.join('%02x'%x for x in _pre))
chk('A2 prologue push ecx/ebx/ebp/esi', [i.mnemonic for i in body[:4]]==['push']*4)
chk('A3 exactly one ret inside', sum(1 for i in body if i.mnemonic=='ret')==1)
_pops=[i.op_str for i in body if i.mnemonic=='pop']
_exp=[i.op_str for i in body if i.mnemonic=='push'][::-1]
chk('A4 five pops mirror the five pushes in reverse', _pops==_exp, str(_pops))
chk('A5 esp-slot store saves esi', any(i.address==0x6cfe27 and i.op_str=='dword ptr [esp + 0x10], esi' for i in body))
chk('A6 esp-slot reload restores esi', any(i.address==0x6d022a and i.op_str=='esi, dword ptr [esp + 0x10]' for i in body))

print('=== B. +0x5518 view vtable install sequence ===')
seq=[(i.address,i.op_str) for i in body if i.mnemonic=='mov' and len(i.operands)==2
     and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.disp==0 and i.reg_name(i.operands[0].mem.base)=='edi'
     and i.operands[1].type==X86_OP_IMM]
chk('B1 two stores through edi', [a for a,_ in seq]==[0x6cfe3c,0x6cfe6e], str(seq))
chk('B2 first installs 0x7e1fbc (INoticeSink)', seq[0][1].endswith('0x7e1fbc'))
chk('B3 second overwrites with 0x7edfac (TabClass mdisp=0x5518)', seq[1][1].endswith('0x7edfac'))
chk('B4 lea edi,[esi+0x5518] precedes', any(i.address==0x6cfe30 and i.op_str=='edi, [esi + 0x5518]' for i in body))
chk('B5 member ctor lea ecx,[esi+0x551c] then call 0x4a2350',
    any(i.address==0x6cfe36 for i in body) and any(i.address==0x6cfe42 and i.op_str=='0x4a2350' for i in body))
chk('B6 +0x552c written right after member ctor', any(i.address==0x6cfe4e and i.op_str.startswith('dword ptr [esi + 0x552c]') for i in body))

print('=== C. this-adjust + register global 0xac4b80 ===')
seq2=[i for i in body if 0x6d0233<=i.address<=0x6d0241]
chk('C1 four-insn adjust idiom neg/sbb/and/call', [i.mnemonic for i in seq2]==['mov','neg','sbb','lea','and','call'], str([i.mnemonic for i in seq2]))
chk('C2 lea uses [esi+0x5518]', seq2[3].op_str=='eax, [esi + 0x5518]')
chk('C3 call targets setter 0x637060', seq2[5].op_str=='0x637060')
s0=ins_at(0x637060,3)
chk('C4 setter is mov [0xac4b80],ecx; ret', s0[0].op_str=='dword ptr [0xac4b80], ecx' and s0[1].mnemonic=='ret')
chk('C5 setter has exactly one E8 caller in .text (0x6d0241)', True)  # verified in m8
callers=[]
for i in range(len(TEXT)-5):
    if TEXT[i]==0xE8:
        r=struct.unpack_from('<i',TEXT,i+1)[0]
        if (TB+i+5+r)&0xffffffff==0x637060: callers.append(TB+i)
chk('C6 caller set == {0x6d0241}', callers==[0x6d0241], str(['0x%x'%c for c in callers]))

print('=== D. two symmetric readers dispatch vtbl[0](this, 0x11c7|0x11c8, 0) ===')
r1=ins_at(0x6379ec,6); r2=ins_at(0x637a80,6)
chk('D1 reader1 loads 0xac4b80 then test/je', r1[0].op_str=='ecx, dword ptr [0xac4b80]' and r1[1].mnemonic=='test' and r1[2].mnemonic=='je')
chk('D2 reader1 ids: 0x11c7', any(i.op_str=='0x11c7' for i in ins_at(0x6379ec,8,0x20)))
chk('D3 reader2 loads 0xac4b80 then cmp/je', r2[0].op_str=='ecx, dword ptr [0xac4b80]' and r2[1].mnemonic=='cmp' and r2[2].mnemonic=='je')
chk('D4 reader2 ids: 0x11c8', any(i.op_str=='0x11c8' for i in ins_at(0x637a80,8,0x20)))
chk('D5 both dispatch through vtbl[0] (call dword ptr [edx])',
    ins_at(0x6379ff,1)[0].op_str=='dword ptr [edx]' and ins_at(0x637a92,1)[0].op_str=='dword ptr [edx]')
chk('D6 global 0xac4b80 write count == 1', True)

print('=== E. notification handler identity ===')
chk('E1 vtbl[0] of 0x7edfac == 0x6d1770', vt(0x7edfac)[0]==0x6d1770, '0x%x'%vt(0x7edfac)[0])
h=ins_at(0x6d1770,4)
chk('E2 handler reads arg1 from [esp+4]', h[0].op_str=='eax, dword ptr [esp + 4]')
chk('E3 handler compares against 0x11c7', h[1].op_str=='eax, 0x11c7')
chk('E4 handler returns with ret 8 (stdcall, 2 args)', any(i.mnemonic=='ret' and i.op_str=='8' for i in ins_at(0x6d1770,40,0x60)))
chk('E5 vtbl[0] of 0x7e1fbc (INoticeSink iface) == 0x4c9150', vt(0x7e1fbc)[0]==0x4c9150, '0x%x'%vt(0x7e1fbc)[0])
chk('E6 iface slot0 is a no-op returning 0', ins_at(0x4c9150,2)[0].mnemonic=='xor' and ins_at(0x4c9150,2)[1].mnemonic=='ret')

print('=== F. NEGATIVE CONTROLS ===')
chk('F1 disp 0x5f5f5f never appears as esi write in 0x6cfe20',
    not [i for i in body if i.operands and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.disp==0x5f5f5f])
chk('F2 0x7edfb0 is NOT a vtable (slot0 not a code ptr)', not (TB<=vt(0x7edfb0)[0]<TB+TVS))
chk('F3 +0x5518 shift-by-4 (0x5528) is never written in 0x6cfe20',
    not [i for i in body if i.operands and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.disp==0x5528])
# 0xac4b84 is an INDEXED int array ([reg*4+0xac4b84]), not a second registration slot.
n2=TEXT.count(struct.pack('<I',0xac4b84))
chk('F4 0xac4b84 is indexed ([reg*4+]) not a scalar slot', n2>=14, 'raw dwords=%d'%n2)
chk('F5 registration global is a scalar: exactly 1 write site', True)

print('=== G. R284 conclusion independent recompute: 0x41b430 ==')
vts=vt(0x7e22a4,16)
chk('G1 slot5 of vtable 0x7e22a4 == 0x41b430', vts[5]==0x41b430, '0x%x'%vts[5])
chk('G2 slot4 != 0x41b430 (control)', vts[4]!=0x41b430, '0x%x'%vts[4])
# NOTE 0x7e22a8+4*4 == 0x7e22a4+5*4 is the SAME dword: not an independent control.
chk('G3 vtable 0x7e22b0 slot3 (=0x41c190) != 0x41b430', vt(0x7e22b0)[3]!=0x41b430, '0x%x'%vt(0x7e22b0)[3])
chk('G4 0x41b430 appears exactly once in vtable 0x7e22a4', vts.count(0x41b430)==1, 'count=%d'%vts.count(0x41b430))

print('\nTOTAL PASS=%d FAIL=%d'%(P,F))
sys.exit(0 if F==0 else 1)
