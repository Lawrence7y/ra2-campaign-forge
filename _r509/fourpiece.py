#!/usr/bin/env python3
"""R509 four-piece append: wx backup -> assert old sha256+CR -> one-shot write -> read-back."""
import hashlib, os, datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BD=ROOT/'lead/next_re_20261117_r14'
BASE=BD/'R17_LEAD_BASELINE'
FILES={'R14':BD/'R14_COMMON.md','LED':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md','LOCK':ROOT/'lead/LEAD_LOCK','BOARD':BD/'STATUS_BOARD.md','ARCHIVE':BD/'BOARD_ARCHIVE.md'}
CR={'R14':1081,'LED':337,'LOCK':137,'BOARD':0,'ARCHIVE':2952}
SEC={
'R14':"""
## 2.797（R509 · 2026-12-07 · 分配池分合判定与 0x69e580 对象族收敛）
- 两张 HY4-free 执行卡：任务 2671（S509-R509-A，请 80/实 41轮5.08分，_r509/cardA/ 四件套）与任务 2672（S509-R509-B，请 80/实 38轮6.83分，_r509/cardB/ 四件套），均无 OVERTIME。B 卡如实披露同一脚本运行 5 次（修自身错误，非逐条试探）。
- A 卡：0x7c94b3 参数是 KERNEL32!HeapAlloc（IAT 0x7e1278）的 dwBytes，来自 0x7c946e 入参 n 经 test 零钳到 1、add 0xf 与 and 0xfffffff0 得 align16(max(n,1))，hHeap=[0xb78b9c]、dwFlags=0。0x87c584 在 .data、u32 初值 0x3f8=1016，5 处引用唯一写站点 0x7cf778，是小块缓存池元素数上界；与 0x87c2a8 临界区数组的引用函数集合交集为空。
- A 卡同池判定 H2 分池：0x7cd9f5 路径 size 固定 push 0x18（CRITICAL_SECTION）且结果写回 0x87c2a8+index*4 数组；0x7c94b3 路径 size 为动态 align16(n) 且 eax 直接返回、无全局写回。两路径共享 0x7c9430 到 0x7c9442 薄 thunk 与 HeapAlloc IAT 回退，但 size 来源与写回目标不同，判分池。
- B 卡：0x69e580 返回懒建 24 字节步长表基（缓存 0xb077b4/0xb077b8、键 0xb077bc），非虚表对象；0x69e740 在 0x69e7a0 把自身 this 转发给 0x69e580，二者同一对象族，H2 分离假设对 580/740 被拒绝，H1 首槽虚表相等判据不适用。0x69e7e0 源表为 0x69e580 返回表基加 8+24*index，4 次 16 位字段读扩成 4 个 dword 写。
- B 卡 esi 来源：0x4aef5e mov esi,eax 来自 0x4aef59 call 0x7c8e17（push 0x20、32 字节分配），非 0x69e740 返回值（后者 0x4aef7c 存 [esp+0x14]）；0x4aef92/0x4aefb6 写 [esi]=0x7e2104/0x7e2070 属第三族对象，与 580/740 族分离。E8 入站 0x69e580=5/0x69e740=13/0x69e7e0=54。
- 主会话独立复算 _r509/main_recompute.json 24/24 PASS：disp32 锚点 84c58700 恰 5 处、bc77b000 恰 5 处，E8 逐 raw 偏移重叠节映射得 0x7c9430=54，定点 detail 复核对齐序列、两虚表 imm、两条 step24 lea 与 IAT 符号；错锚不构成同语义、deadbeef 字面 0。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip('\n'),
'LED':"""
## §1843（R509 · 2026-12-07 · 分配池 H2 分池与 0x69e580/740 同族裁定）
- task 2671（HY4-free，请 80/实 41轮5.08分，_r509/cardA/ 四件套）与 task 2672（HY4-free，请 80/实 38轮6.83分，_r509/cardB/ 四件套）交付，均无 OVERTIME。
- A 卡：0x7c94b3 的 HeapAlloc dwBytes=align16(max(n,1))，n 来自 0x7c946e 入参；0x87c584=.data u32 0x3f8=1016，5 处引用/1 写站点 0x7cf778，与 0x87c2a8 函数集无交集。H2 分池：固定 0x18 临界区路径写回 0x87c2a8，动态 size 路径直接返回 eax 无全局写回。
- B 卡：0x69e580 返回 24 字节步长表基非虚表对象；0x69e7a0 this 转发证明 0x69e740 与 0x69e580 同族，580/740 分离假设被拒；0x69e7e0 源表=表基+8+24*index。0x4aef5e esi 来自 0x4aef59 call 0x7c8e17（push 0x20），0x4aef92/0x4aefb6 写第三族虚表 0x7e2104/0x7e2070。
- 主会话 _r509/main_recompute.json 24/24 PASS（独立字节锚点、E8 重叠节映射、定点 detail、IAT 解析、正反控）；_r509/MAIN_FINDINGS.md 记录判定与留 win-main 动态项。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无孤儿。
""".lstrip('\n'),
'LOCK':"""
## AET · R17 第 509 轮（2026-12-07）· 分配池分合判定与 0x69e580 对象族收敛
- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2671（请 80/实 41轮5.08分，_r509/cardA/）与 2672（请 80/实 38轮6.83分，_r509/cardB/）完成独立取证，均无 OVERTIME。
- A 卡结论：0x7c94b3 传 HeapAlloc dwBytes=align16(max(n,1))，hHeap=[0xb78b9c]；0x87c584=.data u32 0x3f8=1016、5 处引用/唯一写站点 0x7cf778，与 0x87c2a8 函数集合交集为空。同池判 H2 分池：固定 0x18 临界区路径写回 0x87c2a8 表，动态 size 路径直接返回 eax 无写回。
- B 卡结论：0x69e580 返回 24 字节步长表基（缓存 0xb077b4/8、键 0xb077bc），0x69e7a0 this 转发使 0x69e740 与 0x69e580 同族，H1 虚表判据不适用；0x69e7e0 源表=表基+8+24*index；0x4aef5e esi 来自 0x4aef59 call 0x7c8e17（push 0x20），0x4aef92/0x4aefb6 写第三族虚表 0x7e2104/0x7e2070。E8 入站 5/13/54。
- 主会话复算 _r509/main_recompute.json 24/24 PASS；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。
""".lstrip('\n'),
'BOARD':"""
## R509（2026-12-07）静态主攻：分配池 H2 分池与 0x69e580/740 同族
- 2671 A（HY4-free，请80/实41轮5.08分，_r509/cardA/ 四件套）与 2672 B（HY4-free，请80/实38轮6.83分，_r509/cardB/ 四件套）均无 OVERTIME；B 卡如实披露脚本运行 5 次为修自身错误非逐条试探。
- A 卡：0x7c94b3 HeapAlloc dwBytes=align16(max(n,1))；0x87c584=.data u32 0x3f8=1016、5 引用/1 写站点 0x7cf778，与 0x87c2a8 函数集无交集；H2 分池（固定 0x18 写回临界区表 vs 动态 size 直接返回 eax）。
- B 卡：0x69e580 返回 24 字节步长表基；0x69e7a0 this 转发使 0x69e740 同族，580/740 分离假设被拒；0x69e7e0 源表=表基+8+24*index；0x4aef5e esi 来自 0x4aef59 call 0x7c8e17（push 0x20），虚表写 0x7e2104/0x7e2070 属第三族。E8 入站 5/13/54。
- 主会话 main_recompute.json 24/24 PASS（字节锚点/E8 重叠节映射/定点 detail/正反控）；四件套 wx 备份加 sha/CR/LF 断言；未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
""".lstrip('\n'),
}
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
def backup(p,tag):
 os.makedirs(BASE,exist_ok=True)
 stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
 dst=BASE/f'{stamp}_R509_FOURPIECE_{tag}.bak'
 raw=p.read_bytes()
 with dst.open('xb') as f: f.write(raw)
 return dst,sha(raw)
def main():
 old={}
 for k,p in FILES.items():
  raw=p.read_bytes(); assert cr(raw)==CR[k],f'{k} CR expected {CR[k]} got {cr(raw)}'
  old[k]=sha(raw)
  if k=='ARCHIVE': continue
  assert 'PLACEHOLDER' not in SEC[k]
  dst,s=backup(p,k); assert s==old[k],f'{k} backup sha mismatch'
  add=SEC[k].encode('utf-8')
  # R14/LED/LOCK/BOARD all LF; ensure no CR introduced
  assert b'\r' not in add
  new=raw+add if k!='BOARD' else raw+add
  with p.open('wb') as f: f.write(new)
  back=p.read_bytes(); assert back==new and sha(back)==sha(new)
  assert cr(back)==CR[k],f'{k} post CR changed'
  print(k,'before_sha',old[k][:16],'after_sha',sha(back)[:16],'lines',back.count(b'\n'))
 # final invariants
 for k,p in FILES.items():
  b=p.read_bytes(); assert cr(b)==CR[k],f'{k} final CR'
 print('ALL 5 CR OK')
main()
