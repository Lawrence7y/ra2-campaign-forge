# -*- coding: utf-8 -*-
"""R278 main-session independent verification: 0x410800 CampaignClass ctor field init + 4-COL analysis.
All numbers measured. No estimates."""
import sys, re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={a:(m,o) for a,m,o in ROWS}
P=F=0; OUT=[]
def chk(t,c,d=''):
    global P,F
    if c: P+=1; OUT.append('PASS %s %s'%(t,d))
    else: F+=1; OUT.append('FAIL %s %s'%(t,d))
def in_raw(va):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return False
    off=raw+(va-va0); return raw<=off<raw+rawsz
def cstr(va,n=96):
    if not in_raw(va): return None
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    return _data[off:e]
def col(vt):
    c=u32(vt-4)
    if c is None: return None
    return dict(col=c,sig=u32(c),off=u32(c+4),cdOff=u32(c+8),pTD=u32(c+0xc),pCHD=u32(c+0x10))
def cname(pTD):
    return cstr(pTD+8,80) if pTD else None
def body(lo,hi): return [(a,m,o) for a,m,o in ROWS if lo<=a<hi]

OUT.append('== S1: 0x410800 instruction listing (to first ret) ==')
for a,m,o in body(0x410800,0x410954):
    OUT.append('  %06x %-6s %s'%(a,m,o))

OUT.append('== S2: this-relative writes in 0x410800 ==')
# pattern: [ebp + 0xNN] or [ebx] where ebx=[ebp+0x24]
wr=[]
for a,m,o in body(0x410800,0x410954):
    if not m.startswith('mov') and not m.startswith('rep'): continue
    mo=re.match(r'^(?:byte|dword) ptr \[ebp(?: \+ (0x[0-9a-f]+))?\], (.+)$',o)
    if mo:
        off=int(mo.group(1),16) if mo.group(1) else 0
        wr.append((a,off,m,mo.group(2),'ebp'))
        continue
    mo=re.match(r'^(?:byte|dword) ptr \[ebx\], (.+)$',o)
    if mo: wr.append((a,0x24,m,mo.group(1),'ebx'))
for a,off,m,v,base in sorted(wr,key=lambda x:(x[1],x[0])):
    OUT.append('  W %06x this+0x%-3x %s <- %s (via %s)'%(a,off,m,v,base))
chk('A1-vptr0', BY.get(0x410822)==('mov','dword ptr [ebp], 0x7e2000'), str(BY.get(0x410822)))
chk('A2-vptr4', BY.get(0x410829)==('mov','dword ptr [ebp + 4], 0x7e1fe4'), str(BY.get(0x410829)))
chk('A3-ebx-lea', BY.get(0x410812)==('lea','ebx, [ebp + 0x24]'), str(BY.get(0x410812)))
chk('A4-count-writes', len(wr)==8, 'n=%d'%len(wr))

OUT.append('== S3: RTTI of the four vtables ==')
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4):
    c=col(vt)
    OUT.append('  %x COL=%s off=%s cdOff=%s pTD=%s name=%s pCHD=%s'%(
        vt,hex(c['col']),c['off'],c['cdOff'],hex(c['pTD']),cname(c['pTD']),hex(c['pCHD'])))
    pchd=c['pCHD']
    OUT.append('     CHD sig=%s attr=%s numBase=%s pBCA=%s'%(u32(pchd),u32(pchd+4),u32(pchd+8),hex(u32(pchd+0xc))))
chk('B1-off0', col(0x7e2000)['off']==0, str(col(0x7e2000)['off']))
chk('B2-off4', col(0x7e1fe4)['off']==4, str(col(0x7e1fe4)['off']))
chk('B3-off8', col(0x7e1fdc)['off']==8, str(col(0x7e1fdc)['off']))
chk('B4-off12', col(0x7e1fd4)['off']==12, str(col(0x7e1fd4)['off']))
chk('B5-sametd', len({col(v)['pTD'] for v in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4)})==1,'one TD')
chk('B6-samechd', len({col(v)['pCHD'] for v in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4)})==1,'one CHD')
chk('B7-name', cname(col(0x7e2000)['pTD'])==b'.?AVAbstractTypeClass@@', repr(cname(col(0x7e2000)['pTD'])))

OUT.append('== S4: BaseClassDescriptor array of 0x7fb200 ==')
pchd=col(0x7e2000)['pCHD']; pbca=u32(pchd+0xc); n=u32(pchd+8)
OUT.append('  numBase=%d pBCA=%s'%(n,hex(pbca)))
for i in range(n):
    p=u32(pbca+4*i)
    if p is None: OUT.append('  [%d] p=%s UNREADABLE'%(i,hex(pbca+4*i))); continue
    ptd=u32(p); ncb=u32(p+4); mdisp=u32(p+8); pdisp=u32(p+0xc); vdisp=u32(p+0x10); attr=u32(p+0x14)
    OUT.append('  [%d] p=%x pTD=%s name=%s numContained=%s mdisp=%s pdisp=%s vdisp=%s attr=%s'%(
        i,p,hex(ptd),cname(ptd),ncb,mdisp,pdisp,vdisp,attr))
chk('C1-numBase9', n==9, 'numBase=%s'%n)

OUT.append('== S5: vtable slot counts (walk until a dword that is not in .text/.rdata code range) ==')
def slotwalk(vt,cap=80):
    out=[]
    for i in range(cap):
        v=u32(vt+4*i)
        if v is None: break
        out.append(v)
        if v==0: break
    return out
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4):
    s=slotwalk(vt,9)
    OUT.append('  %x first9 slots: %s'%(vt,' '.join('%x'%x for x in s)))
chk('D1-slot0', u32(0x7e2000)==0x410260, hex(u32(0x7e2000)))

OUT.append('== S6: slot0 bodies ==')
for f in (0x410260,0x4105e0,0x410580,0x410590):
    OUT.append('  --- %x'%f)
    for a,m,o in body(f,f+0x40):
        OUT.append('    %06x %-6s %s'%(a,m,o))
        if m=='ret': break

OUT.append('== S7: strings ==')
for s in (0x817828,0x817830,0x81784c,0x817854,0x887734):
    OUT.append('  %x = %r raw=%s'%(s,cstr(s,64),in_raw(s)))
chk('E1-fmt', cstr(0x817828)==b'%08X', repr(cstr(0x817828)))
chk('E2-file', cstr(0x817830)==b'D:\\ra2mdpost\\AbsType.cpp', repr(cstr(0x817830)))
chk('E3-bss', cstr(0x887734) is None, 'BSS not in raw')

OUT.append('== S8: callers of 0x410800 with ecx provenance ==')
callers=[a for a,m,o in ROWS if m in ('call','jmp') and o.strip().endswith('0x410800')]
OUT.append('  n_callers=%d %s'%(len(callers),[hex(a) for a in callers]))
for a in callers:
    ctx=[(x,m,o) for x,m,o in ROWS if a-12<=x<a]
    ecx=[(x,o) for x,m,o in ctx if m=='lea' and o.startswith('ecx')] + \
        [(x,o) for x,m,o in ctx if m=='mov' and o.startswith('ecx')]
    OUT.append('   %06x ecx_src=%s'%(a,ecx[-1] if ecx else None))
chk('F1-17', len(callers)==17, 'n=%d'%len(callers))

OUT.append('')
OUT.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m01_ctor410800.txt','w').write('\n'.join(OUT)+'\n')
print('\n'.join(OUT))
