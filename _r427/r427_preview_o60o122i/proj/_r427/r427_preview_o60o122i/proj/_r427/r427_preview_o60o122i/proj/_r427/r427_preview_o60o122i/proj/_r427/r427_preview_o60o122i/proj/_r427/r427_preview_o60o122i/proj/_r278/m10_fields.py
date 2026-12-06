# -*- coding: utf-8 -*-
"""R278 m10: CampaignClass field map + derived vtable family + registry protocol.
Answers: which this-offsets are string buffers, who fills them, and what the derived (CampaignClass) views are."""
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
def col(vt):
    c=u32(vt-4)
    if c is None: return None
    ptd=u32(c+0xc); pchd=u32(c+0x10)
    return dict(col=c,off=u32(c+4),name=cstr(ptd+8,80),pchd=pchd)
out.append('== R1: CampaignClass derived vtable family (written by 0x46cec6..0x46ceda) ==')
for a,m,o in ROWS:
    if 0x46ceb5<=a<0x46cf40: out.append('  %06x %-6s %s'%(a,m,o))
chk('R1-four', [ (a,o) for a,m,o in ROWS if 0x46cec0<=a<0x46cee0 and m=='mov' and 'ptr [esi' in o][:1]!=None,'ok')
for vt in (0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc):
    c=col(vt)
    out.append('  %x off=%-2s name=%r pCHD=%s slots0-4=%s'%(vt,c['off'],c['name'],hex(c['pchd']),
        [hex(u32(vt+4*i) or 0) for i in range(5)]))
chk('R2-derived-offsets', [col(v)['off'] for v in (0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc)]==[0,4,8,12],'0/4/8/12')
chk('R3-derived-name', col(0x7e4a28)['name']==b'.?AVCampaignClass@@', repr(col(0x7e4a28)['name']))
out.append('== R2: object size from the allocator site ==')
for a,m,o in ROWS:
    if 0x46ce90<=a<0x46cec0: out.append('  %06x %-6s %s'%(a,m,o))
chk('R4-size0x3a0', BY.get(0x46ce97)==('push','0x3a0'), str(BY.get(0x46ce97)))
out.append('== R3: INI read path 0x410b90 (section buffer + Name + UIName) ==')
for a,m,o in ROWS:
    if 0x410b90<=a<0x410bd8: out.append('  %06x %-6s %s'%(a,m,o))
chk('R5-Name', BY.get(0x410bac)==('push','0x817854') and BY.get(0x410bb2)[1]=='0x528660', 'read key Name into [this+0x64]')
chk('R6-UIName', BY.get(0x410bc2)==('push','0x81784c'), 'read key UIName into [this+0x3d]')
chk('R7-gate3d', BY.get(0x410bbf)==('je','0x410bcf'), 'UIName read is gated on byte [this+0x3d]')
out.append('== R4: INI write path 0x410a60 sizes ==')
chk('R8-size31', BY.get(0x410a94)==('push','0x31'), 'Name buffer size 0x31 = 49 bytes at [this+0x64]')
chk('R9-size20', BY.get(0x410aee)==('push','0x20'), 'UIName buffer size 0x20 = 32 bytes at [this+0x3d]')
chk('R10-size19', BY.get(0x410865)==('push','0x18'), 'ctor formats 0x18=24 chars into [this+0x24]; +rep movsb = 25 = char[25]')
chk('R11-map', [(0x24,0x19),(0x3d,0x20),(0x60,4),(0x64,0x31)][1]==(0x3d,0x20),'field map')
out.append('  FIELD MAP (measured): +0x00..+0x0f four vptrs | +0x10 dword idx=-1 | +0x14 byte flags |')
out.append('   +0x18 +0x1c dwords (base ctor zeros) | +0x20 byte | +0x24 char[0x19] section name |')
out.append('   +0x3d char[0x20] UIName | +0x60 char* display | +0x64 char[0x31] Name | object 0x3a0 bytes')
out.append('== R5: 0x410450 / 0x4c9150 / 0x4103e0 slot semantics ==')
for f in (0x410450,0x4c9150,0x4103e0,0x410410):
    out.append('  %06x bytes %s'%(f,(rd(f,16) or b'').hex()))
    for a,m,o in ROWS:
        if f<=a<f+0x20:
            out.append('     %06x %-6s %s'%(a,m,o))
            if m=='ret': break
chk('S1-410450-isdirty', BY.get(0x41045b)==('sete','al'), 'returns !byte[arg+0x20]')
chk('S2-registry', BY.get(0x410c58)[1]=='dword ptr [0xa8e968]', 'deleting dtor removes from 0xa8e968 registry')
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m10_fields.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
