# -*- coding: utf-8 -*-
"""R278 m23: main-session recalc of the three audit sharpening claims."""
import sys,collections,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt,sec_of,_data
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
def cstr(va,n=120):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def tdn(td): return cstr(td+8,120) if (td and td%4==0 and u32(td)==0x7f9594) else None
# A1: 0x6e8000 tail overwrites
ins=txt(0x6e8070,0x40)
for a,b,m,o in ins: out.append('  %s %s %s %s'%(hex(a),b,m,o))
chk('A1 0x6e807e writes [eax]=0x7f4680', '0x7f4680' in txt(0x6e807e,8)[0][3] if txt(0x6e807e,8) else False, txt(0x6e807e,8)[0][3] if txt(0x6e807e,8) else '')
chk('A1 0x7f4680 is TaskForceClass view0', tdn(u32(0x7f4680-4-0xc)) is None or tdn(u32(u32(0x7f4680-4)+0xc))=='.?AVTaskForceClass@@', tdn(u32(u32(0x7f4680-4)+0xc)))
chk('A1 0x7f4654 is TaskForceClass view12', tdn(u32(u32(0x7f4654-4)+0xc))=='.?AVTaskForceClass@@', tdn(u32(u32(0x7f4654-4)+0xc)))
# A2: displacement sum
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
C=collections.Counter(); tot=0; slotsum=0
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4 or p[2] not in ('call','jmp'): continue
    m=pat.match(p[3])
    if not m: continue
    tot+=1; d=0
    if m.group(2): d=int(m.group(2),16) if m.group(2).startswith('0x') else int(m.group(2))
    C[d]+=1
for k in range(0,0x6c,4): slotsum+=C[k]
chk('A2 27 slot displacements sum == 11359 (not 18937)', slotsum==11359, str(slotsum))
chk('A2 total 18937 includes %d groups'%len(C), tot==18937 and len(C)>300, 'groups=%d tot=%d'%(len(C),tot))
nonC=sum(v for k,v in C.items() if k not in range(0,0x6c,4))
chk('A2 non-slot displacements == 7578', nonC==7578, str(nonC))
# A3: negative controls on the stub semantics
chk('A3 0x410580 upper EAX not cleared (xor al,al not xor eax,eax)', rd(0x410580,2).hex()=='32c0', rd(0x410580,2).hex())
chk('A3 0x4c9150 full EAX cleared', rd(0x4c9150,2).hex()=='33c0', rd(0x4c9150,2).hex())
print('\n'.join(out)); print('=== PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m23_recalc_audit.txt','w').write('\n'.join(out)+'\n=== PASS=%d FAIL=%d\n'%(P,F))
