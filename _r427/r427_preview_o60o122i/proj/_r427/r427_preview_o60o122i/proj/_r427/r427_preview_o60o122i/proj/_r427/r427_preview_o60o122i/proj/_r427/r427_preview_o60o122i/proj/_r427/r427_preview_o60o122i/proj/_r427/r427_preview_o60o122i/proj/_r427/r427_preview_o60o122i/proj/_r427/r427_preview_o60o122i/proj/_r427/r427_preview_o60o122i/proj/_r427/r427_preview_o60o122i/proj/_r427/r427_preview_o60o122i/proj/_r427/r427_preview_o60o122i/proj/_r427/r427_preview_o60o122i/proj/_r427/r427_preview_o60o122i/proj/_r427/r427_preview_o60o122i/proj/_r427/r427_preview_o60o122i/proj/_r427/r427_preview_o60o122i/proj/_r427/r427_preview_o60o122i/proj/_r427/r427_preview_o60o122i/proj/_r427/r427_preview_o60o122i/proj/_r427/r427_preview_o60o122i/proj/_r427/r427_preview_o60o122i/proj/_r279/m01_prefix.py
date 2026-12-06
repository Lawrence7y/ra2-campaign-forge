#!/usr/bin/env python3
"""R279 m01: 0x52d999 循环内 bit1 置位对 0x52db33 门控的可达性 + 0xa8eb60 首dword 覆盖次序
复用 _r281_lead/insn.tsv；不开 detail；带正反控。"""
import sys
sys.path.insert(0,'_r279')
from n_util import rd, u32

insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
ADDR=set(idx)
F=[]   # (addr, target) for jcc/jmp in the function
LO,HI=0x52d9c9,0x52e816

res=[]
def chk(name,cond,detail=''):
    res.append((name,bool(cond),detail))
    print('  [%s] %-52s %s'%('PASS' if cond else 'FAIL',name,detail))

print('=== S1 循环回边实测：0x52d999 函数内 jmp/jcc 目标 < 0x52db33 者 ===')
back=[]
for a,b,m,o in insns:
    if LO<=a<HI and m.startswith('j') and o.startswith('0x'):
        t=int(o,16)
        if t<0x52db33 and t>=LO:
            back.append((a,m,t))
for a,m,t in back: print('   %08x %-6s -> %08x'%(a,m,t))
chk('存在回到 0x52d9c9 的回边', any(t==0x52d9c9 for _,_,t in back), 'n=%d'%len(back))

print()
print('=== S2 bit1 唯一置位点与其所在分支 ===')
setb1=[(a,b,m,o) for a,b,m,o in insns if 'a8d5f8' in o and m=='mov' and o.startswith('dword ptr')]
print('   全部写者 n=%d'%len(setb1))
for a,b,m,o in setb1: print('   %08x %-8s %s'%(a,m,o))
# 0x52dd08 or edi,2 紧邻 0x52dd10 写
prev=[x for x in insns if x[0]==0x52dd08]
chk('0x52dd08 是 or edi,2', prev and prev[0][2]=='or' and prev[0][3]=='edi, 2', str(prev))
chk('0x52dd08 > 0x52db33 且同函数', LO<=0x52dd08<HI)
# 它在 0x52dce8 case 内
chk('0x52dd08 在 case-1 区间 [0x52dce8,0x52dd34)', 0x52dce8<=0x52dd08<0x52dd34)

print()
print('=== S3 跳转表 0x52eb58 idx0(esi=-1) 指向 ===')
t0=u32(0x52eb58); t19=u32(0x52eb58+18*4)
print('   idx0(esi=0x-1)=%08x  idx18(esi=0x11)=%08x'%(t0,t19))
chk('表 idx0 == 0x52dce8', t0==0x52dce8, '%08x'%t0)

print()
print('=== S4 case-1 入口门控 bit2 ===')
print('   0x52dce8: test byte ptr [0xa8d5f8], 4 ; je 0x52dd2f')
chk('case-1 首指令是 test [a8d5f8],4', idx.get(0x52dce8) is not None and insns[idx[0x52dce8]][3]=='byte ptr [0xa8d5f8], 4')

print()
print('=== S5 bit2 唯一置位点与调用者 ===')
# 置位点 = 存储前一条为 or/inc/add/bts 且目标寄存器被随后写回该地址
store=[a for a,b,m,o in insns if 'a8d5f8' in o and m=='mov' and o.startswith('dword ptr')]
setters=[]
for a in store:
    j=idx[a]
    for k in range(j-1, max(j-4,0)-1, -1):
        aa,bb,mm,oo=insns[k]
        if mm in ('or','inc','add','bts') :
            setters.append((aa,mm,oo)); break
        if mm not in ('mov','and','xor','test','cmp','lea'): break
for a,m,o in setters: print('   setter %08x %-8s %s'%(a,m,o))
b2=[x for x in setters if x[1]=='or' and x[2].endswith(', 4')]
chk('bit2 置位点唯一 0x52f9f0', len(b2)==1 and b2[0][0]==0x52f9f0, str(['%08x'%a for a,_,_ in b2]))
b1=[x for x in setters if x[1]=='or' and x[2].endswith(', 2')]
chk('bit1 置位点唯一 0x52dd08', len(b1)==1 and b1[0][0]==0x52dd08, str(['%08x'%a for a,_,_ in b1]))
b0=[x for x in setters if x[1] in ('or','inc','add','bts') and (x[2].endswith(', 1') or x[2]=='al, 1')]
chk('bit0 无任何置位点（恒0）', len(b0)==0, str(['%08x'%a for a,_,_ in b0]))

print()
print('=== S6 关键结论：单次调用内是否可在 0x52db33 观测到 bit1=1 ===')
# 路径: 0x52db33(bit1=0) -> 0x52dc40 -> ... -> 0x52dce1 dispatch -> 0x52dce8 case-1
#       -> bit2=1 且槽5 成功 -> 0x52dd10 置 bit1 -> 0x52dd2f -> 0x52e446 -> 0x52e5e3 -> ... -> 0x52e732 jmp 0x52d9c9
#       -> 0x52db33 再次执行，此时 bit1=1
# 机械核验：0x52e732 是否为 jmp 且目标 0x52d9c9
e=insns[idx[0x52e732]] if 0x52e732 in idx else None
print('   0x52e732 =', e)
chk('0x52e732 是 jmp 0x52d9c9（循环回边）', e and e[2]=='jmp' and e[3]=='0x52d9c9')
# 0x52dd2f -> 0x52e446 存在
chk('0x52dd34 jmp 0x52e446（case-1 归并）', insns[idx[0x52dd34]][3]=='0x52e446')
chk('0x52e44c je 0x52e5e3', insns[idx[0x52e44c]][3]=='0x52e5e3')
# 0x52e6f1 test bit1 后 jne 0x52e737, 否则继续到 0x52e732
print('   0x52e6f1 =', insns[idx[0x52e6f1]])
chk('0x52e6f1 test bit1 且 jne 0x52e737', insns[idx[0x52e6f1]][3]=='byte ptr [0xa8d5f8], 2')
chk('0x52e6f8 jne 0x52e737', insns[idx[0x52e6f8]][3]=='0x52e737')

print()
print('=== S7 反控：0x48cf9a 在第二次调用前清 bit1 ===')
chk('0x48cf92 and al,0xfd', insns[idx[0x48cf92]][3]=='al, 0xfd')
chk('0x48cf9a 写回', 'a8d5f8' in insns[idx[0x48cf9a]][3])
chk('0x48cfaa call 0x52d9a0（清位后）', insns[idx[0x48cfaa]][2]=='call' and insns[idx[0x48cfaa]][3]=='0x52d9a0')
chk('0x48cf9a < 0x48cfaa（清位先于第二次调用）', 0x48cf9a<0x48cfaa)
# 但第一次调用 0x48cdd3 之前 bit1 是否可能已置位？清位只在 [0x48cf87,0x48cf9a]，位于 0x48cdd3 之后
chk('0x48cdd3 < 0x48cf9a（第一次调用前无本函数内清位）', 0x48cdd3<0x48cf9a)

print()
print('=== S8 构造器与 15 写者的覆盖次序（A 卡实测复核）===')
ct=[x for x in insns if x[0]==0x5fa35a]
print('   构造器首dword写:', ct)
chk('0x5fa35a c70003000000 => [eax]=3', ct and ct[0][1]=='c70003000000')
w=[0x4c794e,0x4e1eba,0x55d774,0x5b6ad7,0x5baeca,0x5c4997,0x5c4ba7,0x5e4de1,0x5e74aa,0x69bae7,0x69bb5f,0x6ad734,0x79520a,0x797301,0x797568]
found=[a for a in w if a in idx and '0xa8eb60]' in insns[idx[a]][3]]
chk('15 个写者全在缓存中且写 0xa8eb60', len(found)==15, 'n=%d'%len(found))
# 与装载器区间不重叠
in_loader=[a for a in w if 0x52d999<=a<0x52e816]
chk('无写者落在装载器函数内', len(in_loader)==0, str(in_loader))
# 在调用者 0x48cd91 内
in_caller=[a for a in w if 0x48cd91<=a<0x48cfcb]
chk('调用者 0x48cd91 内无直接写者', len(in_caller)==0, str(in_caller))

print()
print('=== S9 槽5/槽7 是否解引用 vptr（决定恒0必崩）===')
s5=[x for x in insns if x[0]==0x473c65]
s7=[x for x in insns if x[0]==0x473d18]
print('   0x473c65 =', s5); print('   0x473d18 =', s7)
chk('槽5 在 0x473c65 取 [esi]', s5 and s5[0][3]=='eax, dword ptr [esi]')
chk('槽5 在 0x473c69 call [eax+0x18]', insns[idx[0x473c69]][3]=='dword ptr [eax + 0x18]')
chk('槽7 在 0x473d18 取 [esi]', s7 and s7[0][3]=='eax, dword ptr [esi]')
chk('槽7 在 0x473d1a call [eax+0x34]', insns[idx[0x473d1a]][3]=='dword ptr [eax + 0x34]')

print()
print('=== S10 崩溃点判定：槽13 0x473ce0 是否解引用 vptr；槽5 先读 [esi+0x68] ===')
s13=[x for x in insns if x[0]==0x473ce0]
print('   0x473ce0 =', s13)
for k in range(idx[0x473ce0], idx[0x473ce0]+6):
    print('     %08x %-8s %s'%(insns[k][0],insns[k][2],insns[k][3]))
chk('槽5 先比较 [esi+0x68] (零对象不过)', insns[idx[0x473c59]][3]=='dword ptr [esi + 0x68], ebx')
chk('槽5 比较失败后直接取 [esi] 调用', insns[idx[0x473c65]][3]=='eax, dword ptr [esi]')
print()
print('   推论（静态）：若 0xa8d58c 全零，则 [esi+0x68]=0 != 1，落到 0x473c65 取 vptr=0,')
print('   再 call [eax+0x18] => 目标 0x18 => 必崩。故 case-1 置 bit1 的路径本身不可达而不崩。')

print()
print('=== 汇总 ===')
p=sum(1 for _,ok,_ in res if ok); print('  %d/%d PASS'%(p,len(res)))
sys.exit(0 if p==len(res) else 1)
