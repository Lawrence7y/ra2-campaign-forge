# -*- coding: utf-8 -*-
"""R278 S2: what the two INI-copy paths in 0x410800 actually write to this.
Measures: string at 0x817828 (%08X), ...+0xffffff bytes; the lea chains; the rep movsd targets."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={a:(m,o) for a,m,o in ROWS}
def in_raw(va):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return False
    off=raw+(va-va0); return raw<=off<raw+rawsz
def cstr(va,n=96):
    if not in_raw(va): return None
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    e=_data.find(b'\0',off)
    return _data[off:e] if 0<=e-off<=n else None
def isb(va):
    if not in_raw(va): return False
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    return _data[off]==0
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' '+d); P+=1 if c else 0; F+=0 if c else 1
# 1) the two format strings used by the copy paths
out.append('== T1: format-string arguments of the two copy paths ==')
for a,strva in ((0x410845,0x817828),(0x410894,None)):
    pass
out.append('  0x410845 push 0x817828 -> %r'%cstr(0x817828,32))
# 2) path A (arg1==0 at 0x41083e jne not taken) : 0x41084b call 0x7c8ef4(dst=[esp+0x14], src=0x817828)
out.append('== T2: 0x7c8ef4 is snprintf-like? bytes + disasm head ==')
b=rd(0x7c8ef4,24); out.append('  bytes %s'%b.hex())
for i in __import__('capstone').Cs(__import__('capstone').CS_ARCH_X86,__import__('capstone').CS_MODE_32).disasm(b,0x7c8ef4):
    out.append('   %x %-6s %s'%(i.address,i.mnemonic,i.op_str))
# 3) stack slot arithmetic: verify [esp+0x14] and [esp+0x1c]/[esp+0x20] alias ebx=[ebp+0x24]
SLOT=4  # after 3 pushes ebx/ebp/esi/edi? measure: sub 0x44 then push ebx,ebp,esi,edi -> esp = E-0x10
out.append('== T3: measured stack slot table in 0x410800 (delta from entry E) ==')
delta=0; slots={}
for a,m,o in ROWS:
    if not (0x410800<=a<0x410954): continue
    if m in ('sub','add') and o.replace(' ','').startswith('esp,'):
        d=int(o.split(',')[1],16); delta += (-d if m=='sub' else d); continue
    if m in ('push','pop'):
        mm=re.search(r'\[esp \+ (0x[0-9a-f]+)\]',o)
        if mm: slots.setdefault(a,[]).append((int(mm.group(1),16)+delta,m,o))
        delta += -4 if m=='push' else 4; continue
    for mm in re.finditer(r'\[esp \+ (0x[0-9a-f]+)\]',o):
        slots.setdefault(a,[]).append((int(mm.group(1),16)+delta,m,o))
out.append('  final delta=%#x (expect -0x44 after epilogue)'%delta)
for a in sorted(slots):
    for off,m,o in slots[a]:
        out.append('   %06x E+%#04x %-6s %s'%(a,off,m,o))
chk('T3-epilogue', delta==-0x44, 'delta=%#x'%delta)
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m02_iniwire.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
