# -*- coding: utf-8 -*-
"""R230 m9：0x407860 = 0xf8 字节 stream 对象构造器（非 0x1b58 分配）+ +0x14 池单例字段图 + 三回调语义定案"""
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
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('=== T1 0x4093c0 / 0x4093f0 体（QPC 计时对） ===')
for f in (0x4093c0,0x4093f0):
    b=body(f)
    print('--- %s %d 条'%(hex(f),len(b)),[(x[2],x[3]) for x in b])
print('\n=== T2 0x4091c0 尾部 + 0x409310 全量（[esi+0x38] 的结构） ===')
b=body(0x4091c0)
print('0x4091c0 %d 条；末 8 条:'%len(b),[(hex(x[0]),x[2],x[3]) for x in b[-8:]])
ck('T2-1 0x4091c0 读 [ecx+0x2c]/[ecx+0x34]/[ecx+0x38] 三角色',all(any(hex(o) in x[3] for x in b) for o in (0x2c,0x34,0x38)))
ck('T2-2 0x409310 = xor edx,edx + call 0x4091c0 + 取 [esi+8]',
   [(x[2],x[3]) for x in body(0x409310)]==[('push','esi'),('mov','esi, ecx'),('xor','edx, edx'),('call','0x4091c0'),('mov','eax, dword ptr [esi + 8]'),('pop','esi'),('ret','')],
   [(x[2],x[3]) for x in body(0x409310)])
print('\n=== T3 [0x87e728] 写入站点（全局单例池头） ===')
for a in [a for a,sz,mn,ops in INS if 'dword ptr [0x87e728], ' == ops[:22]]:
    print('   ',hex(a),[ (x[2],x[3]) for x in INS[IDX[a]-3:IDX[a]+3]])
print('\n=== T4 0x407860 的 4 个调用点之后如何处置返回值 ===')
for site in (0x5bc8cd,0x72072b,0x7522fb,0x752ae6):
    # 找到 call 0x407860 的地址
    cs=[x for x in INS if x[0]<=site+2 and x[2]=='call' and x[3]=='0x407860']
    ca=cs[-1][0] if cs else None
    print(' site',hex(site),'call@',hex(ca) if ca else None,'后 6 条',[(hex(x[0]),x[2],x[3]) for x in INS[IDX[ca]+1:IDX[ca]+7]] if ca else None)
print('\n=== T5 0x407860 体内 call 序列（exec#614 Q3 复算） ===')
calls=[(hex(x[0]),x[3]) for x in body(0x407860) if x[2]=='call']
print(len(calls),calls)
ck('T5-1 体内 call 8 条',len(calls)==8,len(calls))
print('\n=== T6 0xf8 对象字段写全表（0x407860 体内 [ebx+off] 写） ===')
fw=[]
for ad,sz,mn,ops in body(0x407860):
    m=re.match(r'dword ptr \[ebx \+ (0x[0-9a-f]+)\], ',ops)
    if mn=='mov' and m: fw.append((hex(ad),m.group(1),ops.split(', ')[1]))
print(fw)
ck('T6-1 f8 对象字段写 6 处：+0x10/+0x14/+0x18/+0x1c/+0x80/+0x88/+0x30',len(fw)==7,fw)
print('\n=== T7 0x402440 初始化的对象字段（[esi+off] 写） ===')
b2=body(0x402440)
print([(hex(x[0]),x[3]) for x in b2 if x[2] in ('mov','or') and re.search(r'\[esi \+ 0x[0-9a-f]+\], ',x[3])])
print('\n=== T8 0x4036c0 返回对象的 [reg+0xc] = 0x1000 键 ===')
ck('T8-1 0x402440 首 3 条 push esi/mov esi,ecx/mov eax,[esi+0xd4]',
   [(x[2],x[3]) for x in b2[:3]]==[('push','esi'),('mov','esi, ecx'),('mov','eax, dword ptr [esi + 0xd4]')],
   [(x[2],x[3]) for x in b2[:3]])
ck('T8-2 0x402440 mov [esi+0xc],edx 存键',any(x[2]=='mov' and x[3]=='dword ptr [esi + 0xc], edx' for x in b2))
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
