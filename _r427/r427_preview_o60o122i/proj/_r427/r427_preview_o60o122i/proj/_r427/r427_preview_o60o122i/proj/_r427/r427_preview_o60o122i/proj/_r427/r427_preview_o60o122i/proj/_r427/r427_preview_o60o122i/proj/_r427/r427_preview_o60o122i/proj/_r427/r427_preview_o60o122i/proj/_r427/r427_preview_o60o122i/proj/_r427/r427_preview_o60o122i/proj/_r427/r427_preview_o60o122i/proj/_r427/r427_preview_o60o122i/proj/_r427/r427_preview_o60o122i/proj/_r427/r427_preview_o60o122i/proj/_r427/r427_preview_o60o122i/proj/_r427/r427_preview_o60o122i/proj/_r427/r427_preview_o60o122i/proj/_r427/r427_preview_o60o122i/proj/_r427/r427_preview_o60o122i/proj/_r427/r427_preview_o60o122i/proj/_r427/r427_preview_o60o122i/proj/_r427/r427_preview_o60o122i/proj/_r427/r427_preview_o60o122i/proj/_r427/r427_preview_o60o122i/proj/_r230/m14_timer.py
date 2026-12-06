# -*- coding: utf-8 -*-
"""R230 m14：计时抽象层定案 —— 0x409360 一次性初始化（ticks/ms 计算 + 双实现选择）、0x4093c0 QPC→ms、0x4093f0 timeGetTime→ms"""
import sys, struct, re, collections, pefile
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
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
IMP={}
pe=pefile.PE('ra2bench/gamemd.exe', fast_load=False)
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    for imp in e.imports:
        if imp.address: IMP[imp.address]=imp.name.decode() if imp.name else (e.dll.decode()+'#ord%d'%imp.ordinal)
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('=== T1 0x409360..0x4093ae 完整块（一次性初始化） ===')
for ad,sz,mn,ops in INS[IDX[0x409360]:IDX[0x4093af]]:
    tag={0x409368:'[QPC freq]',0x409383:'[div 1000]',0x409393:'[->QPC impl]',0x4093a1:'[->timeGetTime impl]'}.get(ad,'')
    print('  %s %-18s %-34s %s'%(hex(ad),mn,ops,tag))
ck('T1-1 0x409368 call [0x7e11d8]=QueryPerformanceFrequency',IMP.get(0x7e11d8)=='QueryPerformanceFrequency',IMP.get(0x7e11d8))
ck('T1-2 0x409383 call 0x7c92d0 前压栈 0,0x3e8,freq_hi,freq_lo（freq/1000 = ticks per ms）',
   [x[3] for x in INS[IDX[0x40937a]:IDX[0x409383]]]==['0','0x3e8','ecx','edx'],
   [x[3] for x in INS[IDX[0x40937a]:IDX[0x409383]]])
ck('T1-3 商 eax→[0x87e828] 余 edx→[0x87e82c]（并保存）',
   [x[3] for x in INS[IDX[0x409388]:IDX[0x40938d]+1]]==['dword ptr [0x87e828], eax','dword ptr [0x87e82c], edx'],
   [x[3] for x in INS[IDX[0x409388]:IDX[0x40938d]+1]])
ck('T1-4 freq 成功(QPF 返回非 0) → 装 0x4093c0；失败 → 装 0x4093f0',
   [x[2] for x in INS[IDX[0x40936e]:IDX[0x409372]]]==['test','je'] and dwh(0x409399)==0x4093c0 and dwh(0x4093a7)==0x4093f0)
print('\n=== T2 0x4093c0 参数面：QPC 计数器 ÷ (freq/1000) = 毫秒 ===')
for ad,sz,mn,ops in body(0x4093c0): print('   %s %-18s %s'%(hex(ad),mn,ops))
ck('T2-1 0x4093c0 前 4 条：sub esp,8 / lea eax,[esp] / push eax / call [0x7e11d4]=QueryPerformanceCounter',
   [(x[2],x[3]) for x in body(0x4093c0)[:4]]==[('sub','esp, 8'),('lea','eax, [esp]'),('push','eax'),('call','dword ptr [0x7e11d4]')])
ck('T2-2 读 0x87e82c/0x87e828（ticks/ms 商与余）后 call 0x7c92d0',
   any('0x87e82c' in x[3] for x in body(0x4093c0)) and any('0x87e828' in x[3] for x in body(0x4093c0)) and any(x[3]=='0x7c92d0' for x in body(0x4093c0)))
print('\n=== T3 0x4093f0 参数面（timeGetTime 回退，44 条） ===')
b=body(0x4093f0)
print('条数',len(b))
for ad,sz,mn,ops in b: print('   %s %-18s %s'%(hex(ad),mn,ops))
print('\n=== T4 0x7c92d0 = 64 位无符号除（70 条）关键片段 ===')
b7=body(0x7c92d0)
ck('T4-1 0x7c92d0 首 6 条为 push/push/push/xor edi,edi/mov eax,[esp+0x14]/or eax,eax',
   [(x[2],x[3]) for x in b7[:6]]==[('push','edi'),('push','esi'),('push','ebx'),('xor','edi, edi'),('mov','eax, dword ptr [esp + 0x14]'),('or','eax, eax')],
   [(x[2],x[3]) for x in b7[:6]])
ck('T4-2 体内含 neg/sbb 的无符号补偿序列（64 位除法特征）',
   any(x[2]=='neg' for x in b7) and any(x[2]=='sbb' for x in b7))
print('\n=== T5 0x816320 / 0x816324 = 毫秒累加的分数余量（0x4093f0 出口） ===')
ck('T5-1 0x816320/0x816324 是 .data 内相邻 dword（初始 0 / 1，构成 64 位毫秒计数器低/高）',
   sec_of(0x816320)=='.data' and sec_of(0x816324)=='.data' and f2o(0x816324)-f2o(0x816320)==4 and (dwh(0x816320),dwh(0x816324))==(0,1),
   (hex(dwh(0x816320)),hex(dwh(0x816324)),f2o(0x816324)-f2o(0x816320)))
print('   0x816320 =',hex(dwh(0x816320)),' 0x816324 =',hex(dwh(0x816324)))
print('\n=== T6 回调落点语义：0x407a30/0x407a60 把 eax:edx 存 [esi+0x20]/[esi+0x24] 并清 [esi+0xc] 低 3 位与 [esi+0x80] ===')
b3=body(0x407a30)
ck('T6-1 [esi+0x20]=eax / [esi+0x24]=edx（64 位毫秒时间戳）',
   [(x[2],x[3]) for x in b3 if '0x20]' in x[3] or '0x24]' in x[3]]==[('mov','dword ptr [esi + 0x20], eax'),('mov','dword ptr [esi + 0x24], edx')],
   [(x[2],x[3]) for x in b3 if '0x20]' in x[3] or '0x24]' in x[3]])
ck('T6-2 test byte [esi+0xc],3 / 条件内 call 0x4093b0 / and al,0xf8 清位 / mov [esi+0x80],0',
   dwh(0x407a3e)+0x407a42==0x4093b0 and any(x[3]=='al, 0xf8' for x in b3) and any(x[3]=='dword ptr [esi + 0x80], 0' for x in b3))
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
