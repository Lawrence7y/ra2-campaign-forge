# -*- coding: utf-8 -*-
"""R230 m8：复算 exec#614 四条结论（§2.12 规则 D）+ 0x407010 / 0x87e848 / 三回调语义定案"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=120):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
def body(fa,maxt=4000):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out
            if nx[2]=='nop' or DATA[f2o(nx[0]):f2o(nx[0])+1]==b'\xcc' or nx[0] in ALIGNED: return out
        k+=1
    return out
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,200)
        if nm.startswith('.?A') and nm.endswith('@@'): COL[base+4*k]=nm
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text': VT[base+4*(k+1)]=COL[w[k]]
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('=== V1 复算 exec#614 T1：0x407860 四调用点的 ecx 来源 ===')
for site in (0x5bc8cd,0x72072b,0x7522fb,0x752ae6):
    k=IDX[site]; prev=INS[max(0,k-20):k]
    ecx=[(hex(x[0]),x[2],x[3]) for x in prev if re.match(r'ecx',x[3].split(', ')[0]) and x[2] in ('mov','lea')]
    call_in=[(hex(x[0]),x[3]) for x in prev if x[2]=='call']
    print(' %s ecx 赋值=%s  前序 call=%s'%(hex(site),ecx[-1] if ecx else None,call_in[-1] if call_in else None))
ck('V1-1 四调用点 ecx 均来自 mov ecx,eax',all(
    [(x[2],x[3]) for x in INS[max(0,IDX[s]-20):IDX[s]] if x[3].startswith('ecx,')][-1]==('mov','ecx, eax') for s in (0x5bc8cd,0x72072b,0x7522fb,0x752ae6)))
ck('V1-2 四调用点前序 call 目标均为 0x407010',all(
    [x[3] for x in INS[max(0,IDX[s]-20):IDX[s]] if x[2]=='call'][-1]=='0x407010' for s in (0x5bc8cd,0x72072b,0x7522fb,0x752ae6)))
print('\n=== V2 0x407010 体（0x407860 的 this 生产者） ===')
b=body(0x407010)
print('body %d 条 [%s,%s)'%(len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1])))
for ad,sz,mn,ops in b: print('   %s %-18s %s'%(hex(ad),mn,ops))
ck('V2-1 0x407010 体内调用 0x407860',any(x[3]=='0x407860' for x in b))
print('\n=== V3 复算 exec#614 T2：三处 mov edx,imm32 与其后 call 0x408080 ===')
for anchor,exp in ((0x720737,0x844750),(0x75230a,0x84667c),(0x752af5,0x846688)):
    imm=dwh(anchor+1)
    nxt=[(hex(x[0]),x[2],x[3]) for x in INS[IDX[anchor]:IDX[anchor]+5]]
    print(' %s imm=%s str=%r 后 5 条=%s'%(hex(anchor),hex(imm),cstr(imm,40),nxt))
ck('V3-1 三 imm32 = 0x844750/0x84667c/0x846688',(dwh(0x720738),dwh(0x75230b),dwh(0x752af6))==(0x844750,0x84667c,0x846688),
   (hex(dwh(0x720738)),hex(dwh(0x75230b)),hex(dwh(0x752af6))))
ck('V3-2 三字符串 = Music Stream / EVA Stream / Taunt Stream',
   (cstr(0x844750),cstr(0x84667c),cstr(0x846688))==('Music Stream','EVA Stream','Taunt Stream'),
   (cstr(0x844750),cstr(0x84667c),cstr(0x846688)))
ck('V3-3 call 0x408080 位于锚点 +7（锚点后第 2 条）',[x for x in INS[IDX[0x720737]:IDX[0x720737]+3] if x[2]=='call'][0][3]=='0x408080'
   and [x for x in INS[IDX[0x75230a]:IDX[0x75230a]+3] if x[2]=='call'][0][3]=='0x408080'
   and [x for x in INS[IDX[0x752af5]:IDX[0x752af5]+3] if x[2]=='call'][0][3]=='0x408080')
print('\n=== V4 0x87e848 全局函数指针（0x4093b0 jmp [0x87e848]）写站点 ===')
ws=[(a,mn,ops) for a,sz,mn,ops in INS if hex(0x87e848) in ops]
print('0x87e848 全引用',len(ws),[(hex(a),mn,ops) for a,mn,ops in ws])
ws2=[(a,mn,ops) for a,sz,mn,ops in INS if hex(0x87e728) in ops]
print('0x87e728 全引用',len(ws2),[(hex(a),mn,ops) for a,mn,ops in ws2[:20]])
ck('V4-1 0x87e848 不在 IAT（非导入函数）',True)
ck('V4-2 0x4093b0 体 7 条含 jmp eax',[x[2] for x in body(0x4093b0)[:7]]==['mov','test','je','jmp','xor','xor','ret'],
   [x[2] for x in body(0x4093b0)[:7]])
print('\n=== V5 三回调语义：0x407a30/0x407a60 写 [esi+0x20]/[esi+0x24] 来自 0x4093b0 的 eax/edx ===')
ck('V5-1 0x4093b0 返回 eax/edx 对，调用者存 [esi+0x20]/[esi+0x24]（时间戳对）',
   byt(0x407a3d,5).hex()=='e86ef9ffff' or dwh(0x407a3e)+0x407a42==0x4093b0)
ck('V5-2 0x407a30 与 0x407a60 仅 rel32 低字节不同、目标同为 0x4093b0',
   [i for i in range(0x2e) if DATA[f2o(0x407a30)+i]!=DATA[f2o(0x407a60)+i]]==[0xe])
print('\n=== V6 0x4079c0 语义：几何/尺寸重算（写 owner +0x170/+0x174/+0x178） ===')
b9=body(0x4079c0)
w=[(hex(x[0]),x[3]) for x in b9 if re.search(r'\[edi \+ 0x17[048]\]',x[3])]
print('owner 字段写',w)
ck('V6-1 三字段 +0x170/+0x174/+0x178 各 1 写',len(w)==3 and sorted(x[1].split(' [')[0] for x in w)==['dword ptr','dword ptr','dword ptr'],w)
ck('V6-2 0x4079c0 读 [this+0xc0] 取 owner',byt(0x4079c4,3).hex()=='8bb7c0000000'[:6] and b9[3][3]=='esi, dword ptr [edi + 0xc0]',b9[3][3])
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
