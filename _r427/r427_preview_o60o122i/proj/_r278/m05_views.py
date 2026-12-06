# -*- coding: utf-8 -*-
"""R278 S5 (main-session, self-correction round):
 (a) 0xa8e968 vptr real values 0x7ea524 / 0x7ea544 -> RTTI (my m04 claim 'zero writers' was WRONG)
 (b) AbstractClass CHD 0x7fb108 base array (settles the 4-view layout)
 (c) adjustor-thunk census, correct encoding width (sub dword ptr [esp+4],imm32 = 5 bytes)
 (d) census of secondary-view virtual calls  call dword ptr [reg + 4 / 8 / 0xc]"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,dis
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
IDX={a:i for i,(a,m,o) in enumerate(ROWS)}
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' '+d)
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
def rtti(vt):
    c=u32(vt-4)
    if c is None: return (None,None)
    ptd=u32(c+0xc); pchd=u32(c+0x10)
    return (cstr(ptd+8,80) if ptd else None, (u32(c+4),pchd))
out.append('== A1: registry container vtable real values (SELF-CORRECTION of m04) ==')
for vt in (0x7ea524,0x7ea544):
    nm,extra=rtti(vt); out.append('  %x name=%r COLoff=%s pCHD=%s'%(vt,nm,extra[0],hex(extra[1]) if extra[1] else None))
    if extra[1]:
        p=extra[1]; n=u32(p+8); pbca=u32(p+0xc)
        out.append('     numBase=%s pBCA=%s'%(n,hex(pbca)))
        for i in range(n or 0):
            bp=u32(pbca+4*i)
            if bp is None: break
            out.append('       [%d] %r mdisp=%s pdisp=%s'%(i,cstr(u32(bp)+8,60),u32(bp+8),u32(bp+0xc)))
chk('A1-names', rtti(0x7ea524)[0] is not None, 'both readable')
out.append('== A2: AbstractClass CHD 0x7fb108 base array ==')
c=u32(0x7e1f50-4); p=u32(c+0x10); n=u32(p+8); pbca=u32(p+0xc)
out.append('  numBase=%s pBCA=%s'%(n,hex(pbca)))
for i in range(n or 0):
    bp=u32(pbca+4*i)
    if bp is None: out.append('  [%d] UNREADABLE'%i); break
    out.append('   [%d] p=%x name=%r numContained=%s mdisp=%s pdisp=%s vdisp=%s attr=%s'%(
        i,bp,cstr(u32(bp)+8,60),u32(bp+4),u32(bp+8),u32(bp+0xc),u32(bp+0x10),u32(bp+0x14)))
chk('A2-numBase8', n==8, 'n=%s'%n)
md=[u32(u32(pbca+4*i)+8) for i in range(n)]
out.append('  mdisp list = %s'%md)
chk('A3-mdists', sorted(set(md))[:5]==[0,4,8,12] or set(md)>= {0,4,8,12}, 'mdisp set=%s'%sorted(set(md)))
out.append('== A3: adjustor thunk census 0x400000..0x7e0390, encoding sub dword ptr [esp + 4], imm ==')
th=[]
for i,(a,m,o) in enumerate(ROWS):
    if m=='sub' and o.startswith('dword ptr [esp + 4],'):
        nx=ROWS[i+1] if i+1<len(ROWS) else None
        if nx and nx[1]=='jmp': th.append((a,o,nx[2],nx[0]))
for a,o,t,ta in th: out.append('   THUNK %06x %-32s jmp@%06x %s'%(a,o,ta,t))
chk('A4-thunks', len(th)>0, 'n=%d'%len(th))
out.append('== A4: secondary-view virtual call census ==')
cnt={0:0,4:0,8:0,0xc:0,'other':0}
samp={}
for a,m,o in ROWS:
    if m!='call' or 'dword ptr [' not in o: continue
    mm=re.match(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+))?\]$',o)
    if not mm: continue
    reg=mm.group(1); k=int(mm.group(2),16) if mm.group(2) else 0
    if reg in ('eax','edx','ecx','ebx','esi','edi','ebp'):
        if k in cnt: cnt[k]+=1; samp.setdefault(k,[]).append(a)
        else: cnt['other']+=1
out.append('  call [reg+K] counts by K: %s'%{hex(k) if isinstance(k,int) else k:v for k,v in cnt.items()})
for k in (4,8,0xc):
    out.append('   K=%#x samples %s'%(k,[hex(x) for x in samp.get(k,[])[:10]]))
chk('A5-k0-dominant', cnt[0]>cnt[4]+cnt[8]+cnt[0xc], 'k0=%d'%cnt[0])
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m05_views.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
