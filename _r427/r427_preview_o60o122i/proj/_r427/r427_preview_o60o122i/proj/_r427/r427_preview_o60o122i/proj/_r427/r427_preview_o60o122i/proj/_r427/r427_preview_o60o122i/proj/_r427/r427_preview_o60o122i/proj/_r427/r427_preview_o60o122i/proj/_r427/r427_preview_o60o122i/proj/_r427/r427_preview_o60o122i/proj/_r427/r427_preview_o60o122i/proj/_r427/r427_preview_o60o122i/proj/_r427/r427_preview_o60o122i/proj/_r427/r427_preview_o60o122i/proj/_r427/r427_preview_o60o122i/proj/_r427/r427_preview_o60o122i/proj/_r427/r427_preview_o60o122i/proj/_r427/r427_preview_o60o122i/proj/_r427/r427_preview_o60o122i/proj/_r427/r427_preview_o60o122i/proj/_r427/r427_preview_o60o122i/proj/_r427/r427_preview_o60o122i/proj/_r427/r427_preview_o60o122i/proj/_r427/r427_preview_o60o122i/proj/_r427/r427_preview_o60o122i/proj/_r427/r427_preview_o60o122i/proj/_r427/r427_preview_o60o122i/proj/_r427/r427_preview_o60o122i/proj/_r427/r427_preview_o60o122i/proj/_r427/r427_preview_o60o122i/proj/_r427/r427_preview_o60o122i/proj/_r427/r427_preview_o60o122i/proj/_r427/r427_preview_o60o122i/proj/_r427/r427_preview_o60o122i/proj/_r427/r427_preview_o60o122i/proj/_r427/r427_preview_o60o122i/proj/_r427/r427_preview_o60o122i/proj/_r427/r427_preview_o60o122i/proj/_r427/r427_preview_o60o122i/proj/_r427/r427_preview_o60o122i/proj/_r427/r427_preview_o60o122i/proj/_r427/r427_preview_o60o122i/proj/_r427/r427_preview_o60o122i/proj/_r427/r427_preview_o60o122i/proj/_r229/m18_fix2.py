# -*- coding: utf-8 -*-
"""R229 m18：修 m17 的 2 处自错（E4 字节串位数写错；B1 函数尾判据改用 cc 填充块）"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
NA=0; F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print("== E4 订正 ==")
ck('E4 0x4dc77e 6 字节 = dd 81 30 05 00 00（fld qword [ecx+0x530]）',byt(0x4dc77e,6).hex()=='dd8130050000',byt(0x4dc77e,6).hex())
ck('E4b 该 6 字节解码为 fld qword ptr [ecx + 0x530]',
   [(i.mnemonic,i.op_str) for i in md.disasm(byt(0x4dc77e,6),0x4dc77e)]==[('fld','qword ptr [ecx + 0x530]')],
   [(i.mnemonic,i.op_str) for i in md.disasm(byt(0x4dc77e,6),0x4dc77e)])
print("== B1 订正：0x7c91d0 尾判据 ==")
# 找 0x7c91d0 之后第一段 >=4 个连续 0xCC（MSVC 函数间填充），其前最近一条 ret 即函数末指令
o=f2o(0x7c91d0); i=o; found=None
while i<o+0x800:
    if DATA[i:i+4]==b'\xcc\xcc\xcc\xcc': found=i; break
    i+=1
ccva = IMAGEBASE+next(s[1] for s in SECS if s[0]=='.text') + (found-next(s[3] for s in SECS if s[0]=='.text'))
print("   首个 4xCC 块 VA =",hex(ccva) if found else None)
# 反汇编到该点
ins=list(md.disasm(DATA[o:found],0x7c91d0))
print("   指令数 =",len(ins),"末条 =",("%08x"%ins[-1].address),ins[-1].mnemonic,ins[-1].op_str)
rets=[("%08x"%x.address) for x in ins if x.mnemonic.startswith('ret')]
print("   全部 ret 站:",rets)
ck('B1 0x7c91d0 函数体边界：首条 0x7c91d0，末条 ret 且紧跟 4xCC 填充',len(ins)>100 and ins[-1].mnemonic=='ret',(len(ins),ins[-1].mnemonic))
ck('B1b 体内 ret 站 >=2（多出口）',len(rets)>=2,len(rets))
ck('B1c 体内直接 call 0 条',sum(1 for x in ins if x.mnemonic=='call')==0)
print("\n== 复核：m16/m17 其它断言未受影响（抽样 6 条）==")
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
ck('S1 COL 1214 个',len(COL)==1214,len(COL))
ck('S2 cstr 0x844750 = Music Stream',cstr(0x844750,32)=='Music Stream')
ck('S3 0x7e1718 double 1.0',struct.unpack('<d',byt(0x7e1718,8))[0]==1.0)
ck('S4 0x408080 首字节 56',byt(0x408080,1).hex()=='56')
ck('S5 0x4dc760 首字节 8b 81 d4 05 00 00',byt(0x4dc760,6).hex()=='8b81d4050000',byt(0x4dc760,6).hex())
ck('S6 0x407860 首字节 51 53 55',byt(0x407860,3).hex()=='515355',byt(0x407860,3).hex())
print("\n汇总 %d 断言 / %d FAIL"%(NA,len(F)))
if F: print(F)
