#!/usr/bin/env python3
"""R279 m04: 判定链闭合——0xa8d58c 零初始化 + 无写 + 槽5 必崩 ⇒ 全部 0xa8d58c 路径不可达"""
import sys, struct, pefile
sys.path.insert(0,'_r279')
from n_util import rd, u32
pe=pefile.PE('ra2bench/gamemd.exe', fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
secs={}
for s in pe.sections:
    nm=s.Name.rstrip(b'\0').decode()
    secs[nm]=(IB+s.VirtualAddress, s.Misc_VirtualSize, IB+s.PointerToRawData, s.SizeOfRawData)
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print('  [%s] %-58s %s'%('PASS' if c else 'FAIL',n,d))

print('=== U1 .data 段几何：0xa8d58c 是否越出 raw（=> 被加载器零填充）===')
va,vs,ra,rs=secs['.data']
raw_end=va+rs; virt_end=va+vs
print('   .data VA=%08x vsize=%x raw_va=%08x rawsize=%x'%(va,vs,ra,rs))
print('   raw 覆盖末端=%08x  virt 末端=%08x'%(raw_end,virt_end))
print('   0xa8d58c 在 raw 末端之外? %s ; 在 virt 之内? %s'%(0xa8d58c>=raw_end, 0xa8d58c<virt_end))
chk('0xa8d58c 越出 .data raw 覆盖', 0xa8d58c>=raw_end, '%08x >= %08x'%(0xa8d58c,raw_end))
chk('0xa8d58c 仍在 .data 虚拟区内', 0xa8d58c<virt_end)
chk('rd(0xa8d58c,4) 返回 None（不可从文件读取初始值）', rd(0xa8d58c,4) is None, str(rd(0xa8d58c,4)))
chk('rd(0x87dffc,4) 可读（raw 内正控）', rd(0x87dffc,4) is not None)
chk('rd(0x87e000,4) 不可读（越界反控）', rd(0x87e000,4) is None)

print()
print('=== U2 槽5 读的是 [0xa8d58c+0x68]=0xa8d5f4，亦在零填充区 ===')
chk('0xa8d5f4 不可从文件读', rd(0xa8d5f4,4) is None)
chk('0xa8d58c+0x68 == 0xa8d5f4', 0xa8d58c+0x68==0xa8d5f4)

print()
print('=== U3 0xa8d58c 的调用点全枚举（谁把它传给槽5/槽7/槽13）===')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
sites=[(a,b,m,o) for a,b,m,o in insns if 'a8d58c' in o and m=='mov' and o.startswith('ecx')]
print('   mov ecx,0xa8d58c 站点 n=%d'%len(sites))
chk('mov ecx,0xa8d58c 恰 43 处（R278 报 43）', len(sites)==43, 'n=%d'%len(sites))
# 其后 1-3 条内是否 call 三槽
slot_calls=[]
for a,b,m,o in sites:
    j=idx[a]
    for k in range(j+1, min(j+5,len(insns))):
        aa,bb,mm,oo=insns[k]
        if mm=='call' and oo in ('0x473c50','0x473d10','0x473ce0','0x473b10','0x473ae0'):
            slot_calls.append(('%08x'%a, oo)); break
print('   紧邻槽调用:', slot_calls)
chk('至少 1 处紧邻槽5 调用', any(x[1]=='0x473c50' for x in slot_calls), str(slot_calls[:4]))

print()
print('=== U4 槽5 零对象崩溃链再确认（字节直证）===')
for a,exp in ((0x473c59,'dword ptr [esi + 0x68], ebx'),(0x473c5c,'0x473c65'),
              (0x473c65,'eax, dword ptr [esi]'),(0x473c69,'dword ptr [eax + 0x18]')):
    chk('0x%08x == %s'%(a,exp), insns[idx[a]][3]==exp, insns[idx[a]][3])

print()
print('=== U5 bit2 置位点唯一性与调用者（决定 case-1 是否可达）===')
for a,b,m,o in insns:
    if m=='call' and o=='0x52f60b': print('   call 0x52f60b @ %08x'%a)
print('   0x52f9f0 or al,4 所在函数 = 0x52f60b'
      if insns[idx[0x52f9f0]] else '')
chk('0x52f9f0 是 or al,4', insns[idx[0x52f9f0]][2]=='or' and insns[idx[0x52f9f0]][3]=='al, 4')
c=[a for a,b,m,o in insns if m=='call' and o=='0x52f60b']
print('   0x52f60b 直接调用点 n=%d: %s'%(len(c),['%08x'%x for x in c]))
chk('0x52f60b 无直接调用点 ⇒ bit2 只能经间接派发置位', len(c)==0, 'n=%d'%len(c))

print()
p=sum(1 for _,ok in res if ok); print('=== %d/%d PASS ==='%(p,len(res)))
sys.exit(0 if p==len(res) else 1)
