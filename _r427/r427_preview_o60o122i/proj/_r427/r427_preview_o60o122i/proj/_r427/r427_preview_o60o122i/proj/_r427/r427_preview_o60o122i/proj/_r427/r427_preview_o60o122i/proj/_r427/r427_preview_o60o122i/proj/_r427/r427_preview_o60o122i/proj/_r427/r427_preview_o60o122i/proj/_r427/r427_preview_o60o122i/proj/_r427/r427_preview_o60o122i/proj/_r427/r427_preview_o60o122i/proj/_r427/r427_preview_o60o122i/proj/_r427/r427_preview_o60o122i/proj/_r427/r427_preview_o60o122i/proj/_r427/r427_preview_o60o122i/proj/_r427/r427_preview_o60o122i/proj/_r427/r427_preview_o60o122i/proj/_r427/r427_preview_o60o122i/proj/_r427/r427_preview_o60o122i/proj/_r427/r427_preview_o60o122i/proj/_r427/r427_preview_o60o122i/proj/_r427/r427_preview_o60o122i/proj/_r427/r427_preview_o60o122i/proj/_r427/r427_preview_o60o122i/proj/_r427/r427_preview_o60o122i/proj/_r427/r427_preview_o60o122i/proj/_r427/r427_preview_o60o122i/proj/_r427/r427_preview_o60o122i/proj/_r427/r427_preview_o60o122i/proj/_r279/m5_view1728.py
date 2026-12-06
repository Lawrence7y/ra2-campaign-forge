# -*- coding: utf-8 -*-
"""R279 m5: 0x7e2250（AircraftClass mdisp=1728 次视图）真实槽数与其 8 个调用站点的一致性。
R276 记载 AircraftClass 五视图 341/9/1/1/6（顺序 0x7e22a4,0x7e2288,0x7e2280,0x7e2278,0x7e2250）。
m4 用「dword 落 .text 连续长度」得 0x7e2250 = 9 槽，与记载 6 冲突，且调用站点用到槽 6/7/8。
本轮判别：若 0x7e2250 真实长度 6，则 dword[0x7e2250+24..] 必是下一张表的槽（其前面无 COL 签名，
或属于另一类）；若长度 9，则记载的 6 是另一种计数口径（例如去重后不同函数数）。
同时修 m4 的字节解码缺陷：ff 5x 的 mod=01 形态是 disp8（不是 disp32），m4 的 decode 只认 mod=2。"""
import sys,struct,collections,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=n,off=dw(c+4),td=td)
VIEWS=[0x7e22a4,0x7e2288,0x7e2280,0x7e2278,0x7e2250]
for vt in VIEWS:
    col=dw(vt-4)
    n=dw(vt-8)
    d=[dw(vt+4*k) for k in range(12)]
    textd=[x for x in d if x and sec_of(x)[0]=='.text']
    runlen=0
    while runlen<12 and d[runlen] and sec_of(d[runlen])[0]=='.text': runlen+=1
    p('V',hex(vt),'COL',hex(col) if col else None,'mdisp',COLS[col]['off'] if col in COLS else None,
      'name',COLS[col]['name'] if col in COLS else None,
      'vt-8',hex(n) if n is not None else None,
      'runlen',runlen,'distinct targets',len(set(textd)),
      'dwords',[hex(x) if x else None for x in d[:11]])
# what follows the 0x7e2250 run
end=0x7e2250+4*9
p('E0 dwords at 0x7e2250 run end (hex bytes):',B[sec_of(end)[1]:sec_of(end)[1]+32].hex(' '))
p('E0 is dword at end a COL? ',dw(end) in COLS,'COL?',dw(end) in COLS)
p('E0 next 8 dwords',[hex(dw(end+4*i)) if dw(end+4*i) else None for i in range(8)])
# is there a vtable starting at end? (dword[end] in .text and dword[end-4] is COL)
p('E1 vtable-start test at end:',(dw(end) is not None and sec_of(dw(end))[0]=='.text' and dw(end-4) in COLS))
# R276 vfunc count 6: is it「去重后不同函数数」? count distinct in first run
d=[dw(0x7e2250+4*k) for k in range(9)]
p('E2 0x7e2250 9 slots distinct',len(set(d)),'values',[hex(x) for x in d])
# m4 fix: re-decode all 8 pair sites with a correct mod/rm decoder
def decode_mem_disp(a):
    nm,o=sec_of(a)
    raw=B[o:o+8]
    if raw[0]!=0xff: return ('notff',raw.hex(' '))
    modrm=raw[1]; mod=modrm>>6; rm=modrm&7
    if mod==0 and rm==5: return ('abs',struct.unpack_from('<i',B,o+2)[0])
    if mod==0: return ('reg',0)
    if mod==1 and rm!=4: return ('disp8',struct.unpack_from('<b',B,o+2)[0])
    if mod==2 and rm!=4: return ('disp32',struct.unpack_from('<i',B,o+2)[0])
    if mod==1 and rm==4: return ('sib8',struct.unpack_from('<b',B,o+3)[0])
    if mod==2 and rm==4: return ('sib32',struct.unpack_from('<i',B,o+3)[0])
    return ('other',raw.hex(' '))
SITES=[(0x4177ba,1728,0x4177c7,12),(0x4180e0,1728,0x4180ed,24),(0x4182bf,1728,0x4182cc,24),
       (0x418657,1728,0x418664,24),(0x41868e,1728,0x41869b,24),(0x4197dd,1728,0x4197ea,24),
       (0x41aa30,1728,0x41aa3d,28),(0x4d019e,1728,0x4d01ab,32)]
p('E3 site-by-site byte decode (fixed decoder) + slot target:')
TARGET_VT=0x7e2250
d=[dw(TARGET_VT+4*k) for k in range(9)]
ok=0
for la,ld,ca,cd in SITES:
    kind,val=decode_mem_disp(ca)
    slot=cd//4
    tgt=d[slot] if 0<=slot<9 else None
    p('   load@0x%x %s | call@0x%x %s %s=%s | slot %d -> %s'%(
        la,B[sec_of(la)[1]:sec_of(la)[1]+6].hex(' '),ca,B[sec_of(ca)[1]:sec_of(ca)[1]+4].hex(' '),
        kind,val,slot,hex(tgt) if tgt else None))
    if val==cd and (cd%4)==0 and 0<=slot<9 and tgt and sec_of(tgt)[0]=='.text': ok+=1
p('E3 sites where byte-decoded disp == capstone disp and slot is a valid .text target:',ok,'/',len(SITES))
# control: same 8 offsets applied to a random .text function address
SLOTFN=set(x for x in d if x)
p('E4 0x7e2250 slot targets distinct set',len(SLOTFN),'of 9')
open('_r279/m5.txt','w').write('\n'.join(OUT)+'\n')
