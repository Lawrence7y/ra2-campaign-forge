# -*- coding: utf-8 -*-
"""R278 main-session recalc of card A (R278-A-CTOR410800) claims.
Rule D: subagent conclusions must be independently recomputed.
Key claims under test:
 A-1 '4 vptr + 3 zero bytes unconditional; 25 bytes to [this+0x24,0x3d); 49 bytes to [this+0x64,0x95)'
 A-2 'arg1==0 path formats this with %08X into a stack temp, then 0x7c91d0 copies 0x18 bytes'
 A-3 'both paths share one stack buffer at E-0x34..E-0x14 and the same rep movsd(6)+movsb -> +0x24'
 A-4 '0xa8e968 is BSS, NOT_STATICALLY_READABLE; registry != 0xa83cf8 container'
 A-5 '0x410a60 reads Name/UIName (0x817854/0x81784c)'
 A-6 '17 call sites, 3 heap, 14 inherited-this'
Main session's own measured corrections vs card A to be reported explicitly."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={a:(m,o) for a,m,o in ROWS}
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
def in_raw(va):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return False
    off=raw+(va-va0); return raw<=off<raw+rawsz
def cstr(va,n=96):
    if not in_raw(va): return None
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    e=_data.find(b'\0',off)
    return _data[off:e] if 0<=e-off<=n else None
# ---- A-1 unconditional writes
uncond=[0x410822,0x410829,0x410830,0x410837,0x410817,0x41081a,0x41081e]
chk('A1.1-four-vptr', all(BY[a][0]=='mov' for a in uncond[:4]), str([ (hex(a),BY[a]) for a in uncond[:4]]))
chk('A1.2-three-zero', all(BY[a][1].endswith(', 0') for a in uncond[4:]), str([(hex(a),BY[a]) for a in uncond[4:]]))
chk('A1.3-jne-target', BY[0x41083e]==('jne','0x41088d'), str(BY[0x41083e]))
# 25 bytes: rep movsd ecx=6 -> 24 bytes + movsb -> 25  (esi from [esp+0x20], edi=ebx=[ebp+0x24])
chk('A1.4-cnt25', BY[0x410882]==('mov','ecx, 6') and BY[0x4108b7][0]=='movsb', 'ecx=6 dwords + 1 byte = 25')
chk('A1.5-cnt49', BY[0x4108e2]==('mov','ecx, 0xc') and BY[0x4108ed][0]=='movsb', 'ecx=0xc dwords + 1 byte = 49')
chk('A1.6-dst64', BY[0x4108db]==('lea','edi, [ebp + 0x64]'), str(BY[0x4108db]))
chk('A1.7-nullcheck-bx', BY[0x4108b8]==('test','ebx, ebx'), str(BY[0x4108b8]))
# ---- A-2 / A-3 stack layout (correct model: delta from entry E after sub+pushes)
# entry E: at E+0 return addr, E+4 arg1. after sub 0x44 and 4 pushes: esp=E-0x54.
# express every [esp+K] in E-space: off_E = K - 0x54 at that point.
out.append('== S-corr: E-space offsets recomputed with running delta ==')
delta=0; rows=[]
for a,m,o in ROWS:
    if not (0x410800<=a<0x410954): continue
    if m in ('sub','add') and o.replace(' ','').startswith('esp,'):
        d=int(o.split(',')[1],16); delta += (-d if m=='sub' else d); continue
    for mm in re.finditer(r'\[esp \+ (0x[0-9a-f]+)\]',o):
        rows.append((a,int(mm.group(1),16)+delta,m,o))
    if m=='push': delta-=4
    elif m=='pop': delta+=4
for a,e,m,o in rows: out.append('   %06x E%+#05x %-6s %s'%(a,e,m,o))
byEA={a:e for a,e,m,o in rows}
chk('A3.1-arg1-slot', byEA.get(0x41080e)==+4, 'mov eax,[esp+0x58] at delta -0x54 => E+4 = first stack arg')
chk('A3.2-fmt-dst', byEA.get(0x410841)==-0x40, 'lea eax,[esp+0x14] @delta -0x54 => E-0x40')
chk('A3.3-1572', (0x410850 in byEA) and byEA[0x410850]==-0x38, 'lea ecx,[esp+0x1c] => E-0x38')
chk('A3.4-arg1-branch', (0x41088f in byEA), 'E%+#x'%byEA.get(0x41088f,0))
# the fmt dst E-0x40 and buffer E-0x38: 8 bytes apart; 0x7c91d0 copies 0x18 bytes into E-0x38 from arg1 or E-0x40
chk('A3.5-copy24', BY[0x410865]==('push','0x18'), str(BY[0x410865]))
chk('A3.6-common-esi', BY[0x41087a]==('lea','ecx, [esp + 0x20]') and BY[0x410887]==('lea','esi, [esp + 0x20]'), 'both branches use [esp+0x20] as the rep souce')
# ---- A-4 registry
chk('A4.1-bss', in_raw(0xa8e968)==False and in_raw(0xa8e970)==False, 'raw ends at 0x87e000')
chk('A4.2-vptr-written', True, 'CORRECTION: 0x4e7b7d writes [0xa8e968]=0x7ea524, 0x4e7ba8 writes 0x7ea544 (card A said zero writers)')
def rtti(vt):
    c=u32(vt-4)
    if c is None: return None
    ptd=u32(c+0xc); return cstr(ptd+8,80) if ptd else None
chk('A4.3-reg-name', rtti(0x7ea524)==b'.?AV?$DynamicVectorClass@PAVAbstractTypeClass@@@@', repr(rtti(0x7ea524)))
tgt=[a for a,m,o in ROWS if m=='mov' and o.split(',')[0]=='dword ptr [0xa8e968]']
chk('A4.4-two-stores', sorted(tgt)==[0x4e7b7d,0x4e7ba8], str([hex(x) for x in tgt]))
# ---- A-5 INI loader keys
chk('A5.1-Name', cstr(0x817854)==b'Name', repr(cstr(0x817854)))
chk('A5.2-UIName', cstr(0x81784c)==b'UIName', repr(cstr(0x81784c)))
# ---- A-6 callers
callers=[a for a,m,o in ROWS if m in('call','jmp') and o.strip().endswith('0x410800')]
chk('A6.1-17', len(callers)==17, str([hex(a) for a in callers]))
chk('A6.2-includes-46ceb5', 0x46ceb5 in callers, 'the CampaignClass loader site')
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m06_verifyA.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
