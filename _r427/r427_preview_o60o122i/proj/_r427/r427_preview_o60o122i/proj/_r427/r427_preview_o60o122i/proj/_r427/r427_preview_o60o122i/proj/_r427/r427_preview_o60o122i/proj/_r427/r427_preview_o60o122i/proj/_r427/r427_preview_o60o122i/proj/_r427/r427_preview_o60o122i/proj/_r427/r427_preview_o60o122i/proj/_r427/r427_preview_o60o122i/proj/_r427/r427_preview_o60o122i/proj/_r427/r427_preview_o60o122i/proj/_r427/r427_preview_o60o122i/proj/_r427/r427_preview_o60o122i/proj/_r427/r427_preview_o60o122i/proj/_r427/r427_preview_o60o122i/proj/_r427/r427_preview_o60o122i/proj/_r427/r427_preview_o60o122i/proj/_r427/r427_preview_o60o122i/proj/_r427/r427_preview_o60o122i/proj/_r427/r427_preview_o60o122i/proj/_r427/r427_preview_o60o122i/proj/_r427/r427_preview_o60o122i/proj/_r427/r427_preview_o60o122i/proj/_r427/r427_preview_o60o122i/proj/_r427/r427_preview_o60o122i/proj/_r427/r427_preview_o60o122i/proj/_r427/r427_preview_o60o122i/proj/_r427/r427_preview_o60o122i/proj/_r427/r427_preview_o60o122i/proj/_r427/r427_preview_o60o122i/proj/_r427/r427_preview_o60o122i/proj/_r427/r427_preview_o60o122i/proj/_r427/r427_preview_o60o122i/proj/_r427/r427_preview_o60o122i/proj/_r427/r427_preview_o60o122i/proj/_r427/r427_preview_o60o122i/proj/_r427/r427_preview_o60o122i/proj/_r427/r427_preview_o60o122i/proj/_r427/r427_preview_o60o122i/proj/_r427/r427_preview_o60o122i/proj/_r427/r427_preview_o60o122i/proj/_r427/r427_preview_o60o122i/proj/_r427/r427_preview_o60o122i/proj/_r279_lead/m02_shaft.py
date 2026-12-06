#!/usr/bin/env python3
"""R279 m02: case-1 循环可达性与零对象崩溃点的联合判定 + 6 位写者全表 + 正反控"""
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
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c)))
    print('  [%s] %-56s %s'%('PASS' if c else 'FAIL',n,d))

print('=== T1 case-1 进入位点全枚举（哪些分支跳到 0x52dce8）===')
hits=[(a,m,o) for a,b,m,o in insns if m.startswith('j') and o=='0x52dce8']
for a,m,o in hits: print('   %08x %-6s %s'%(a,m,o))
# dispatch 只能经 0x52dce1 lea/jmp
chk('0x52dce1 jmp [eax*4+0x52eb58] 是唯一派发', insns[idx[0x52dce1]][3]=='dword ptr [eax*4 + 0x52eb58]')
chk('派发前 0x52dcd8 cmp eax,0x12', insns[idx[0x52dcd8]][3]=='eax, 0x12')
chk('0x52dcd5 lea eax,[esi+1]', insns[idx[0x52dcd5]][3]=='eax, [esi + 1]')
print('   => esi=-1 (0xffffffff) 时 eax=0，查表 idx0 => 0x52dce8')

print()
print('=== T2 回边后 esi 是否仍为 -1（决定 case-1 能否二次进入）===')
for a,b,m,o in insns:
    if 0x52e6e0<=a<=0x52e75f and m in ('mov','xor','lea','inc','dec') and o.startswith('esi'):
        print('   %08x %-8s %s'%(a,m,o))
print('   0x52e732 jmp 0x52d9c9 ; 0x52e75f jmp 0x52d9c9')
chk('0x52e75f jmp 0x52d9c9', insns[idx[0x52e75f]][3]=='0x52d9c9')
# 0x52d9c9 之后 esi 何时被重写
# 到达 0x52db33 无需 esi 不变：只需 [0x52d9c9,0x52db33) 内无分支跳出该区间
out=[]
for a,b,m,o in insns:
    if 0x52d9c9<=a<0x52db33 and m.startswith('j') and o.startswith('0x'):
        t=int(o,16)
        # 0x52db2b 处的门控 A 自身属于"跳过点"，不是区间逃逸
        if a==0x52db2d: continue
        if not (0x52d9c9<=t<0x52db33): out.append(('%08x'%a,m,'%08x'%t))
print('   跳出 [0x52d9c9,0x52db33) 的分支:', out if out else '无')
chk('重入后必达 0x52db33（区间内除门控A外无外跳）', len(out)==0, str(out))
nxt=[(a,m,o) for a,b,m,o in insns if 0x52d9c9<=a<0x52db33 and m=='mov' and o.startswith('esi')]
for a,m,o in nxt: print('   esi 重写 %08x %-8s %s'%(a,m,o))
print('   => esi 重写只阻止二次进入 case-1，不阻止到达 0x52db33')

print()
print('=== T3 0xa8d5f8 六写者完整位语义表 ===')
rows=[]
for a,b,m,o in insns:
    if 'a8d5f8' in o and m=='mov' and o.startswith('dword ptr'):
        # 回溯最近的 or/and on same reg or al
        j=idx[a]; op='?'
        for k in range(j-1,max(j-4,0)-1,-1):
            if insns[k][2] in ('or','and'):
                op='%08x %s %s'%(insns[k][0],insns[k][2],insns[k][3]); break
        rows.append((a,op))
for a,op in rows: print('   %08x  <- %s'%(a,op))
chk('写者恰 6 个', len(rows)==6, 'n=%d'%len(rows))
chk('置位类恰 2 个(or edi,2 / or al,4)', sum(1 for _,o in rows if ' or ' in o)==2)
chk('清位类恰 4 个(and al,0xfd x3 / and al,0xfe x1)',
    sum(1 for _,o in rows if ' and ' in o)==4)

print()
print('=== T4 槽5 在零对象上的行为链（崩溃点）===')
chain=[(0x473c59,'dword ptr [esi + 0x68], ebx'),
       (0x473c5c,'0x473c65'),
       (0x473c65,'eax, dword ptr [esi]'),
       (0x473c69,'dword ptr [eax + 0x18]')]
for a,exp in chain:
    print('   %08x %-8s %-30s  exp=%s'%(a,insns[idx[a]][2],insns[idx[a]][3],exp))
for a,exp in chain: chk('0x%08x 符合'%a, insns[idx[a]][3]==exp)
print('   零对象: [esi+0x68]=0 -> jne 0x473c65 -> eax=[esi]=0 -> call [0x18] = 访问 0x18 => 必崩')

print()
print('=== T5 反控：另一零初始化全局 0xa8d5a4 确无写者 ===')
import struct
blob=rd(0x401000,0x7e038d-0x401000)
pat=struct.pack('<I',0xa8d5a4)
cnt=0; i=blob.find(pat)
while i>=0: cnt+=1; i=blob.find(pat,i+1)
print('   0xa8d5a4 立即数出现 %d 次'%cnt)
chk('反控 0xa8d5a4 立即数出现 0', cnt==0, 'n=%d'%cnt)
# 正控：0xa8d58c 应立即数出现 64 次（R278 结论）
pat2=struct.pack('<I',0xa8d58c); c2=0; i=blob.find(pat2)
while i>=0: c2+=1; i=blob.find(pat2,i+1)
print('   正控 0xa8d58c 立即数出现 %d 次（R278 报 64）'%c2)
chk('正控 0xa8d58c 出现 64', c2==64, 'n=%d'%c2)

print()
p=sum(1 for _,ok in res if ok); print('=== %d/%d PASS ==='%(p,len(res)))
sys.exit(0 if p==len(res) else 1)
