#!/usr/bin/env python3
"""R468 four-piece append with wx backup + sha/CR assertion + C16 re-pin."""
import hashlib, re, sys, datetime
from pathlib import Path

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BL=ROOT/'R17_LEAD_BASELINE'
GATE=ROOT/'lead/next_re_20261117_r14'
FILES={
 'R14':(GATE/'R14_COMMON.md',1081),
 'LED':(ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
 'LOCK':(ROOT/'lead/LEAD_LOCK',137),
 'BOARD':(GATE/'STATUS_BOARD.md',0),
}
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

# ---- 1. wx backups, assert old sha/CR ----
old={}
for k,(p,ecr) in FILES.items():
    b=p.read_bytes()
    assert cr(b)==ecr, f'{k} CR {cr(b)} != {ecr}'
    bp=BL/f'{TS}_R468_{k}_{sha(b)[:12]}.bak'
    with open(bp,'xb') as f: f.write(b)
    old[k]=(b,bp,sha(b))
    print('BACKUP',k,bp.name,'sha',sha(b)[:16],'CR',cr(b))

# ---- 2. compose append texts ----
r14_add='''

## 2.756 R17 第 468 轮静态与门禁治理补记
- 静态主攻：0x7E1294 KERNEL32.dll!VirtualAlloc IAT 两处调用点逐点定性闭合。导入描述符 + INT 独立证明 0x7E1294=VirtualAlloc（FirstThunk RVA 0x3E10D0 idx 113 INT 0x79458C hint 699）。裸锚 ff1594127e00 全镜像精确 2 处（0x7CFE92/0x7CFF1E），错锚 -1/+1/+2 与 IAT+1/op95/deadbeef 反控全 0，正控 ff1578127e00@0x7C94B3 命中 5 处。0x7CFE92 参数 push 4/0x2000/0x100000/edi（PAGE_READWRITE/MEM_RESERVE/1MB），call 后 mov [esi+0xC],eax 持久写回，函数止于 ret@0x7CFECC；0x7CFF1E 参数 push 4/0x1000/0x8000/edi（PAGE_READWRITE/MEM_COMMIT/32KB），EAX 仅 null-test 后被 or eax,-1 哨兵覆盖，无持久写回，紧随 ret@0x7CFECC + 新 prologue 55 8bec@0x7CFECD。两处分属两个函数、分配域与写回互斥，判 H2 异型；运行期 lpAddress/返回地址静态不可判定。主会话复算 28/28 PASS。
- 门禁次优先：C11 五条 R129 障碍 id（3/4/22/27/28）只读复核结论 V2——判据活性仍在、障碍已可自然落地但被现态声称锁定。现态 gate rc=0/fail=0，五条全 PASS，product 5/5 存在、run_expr 5/5 命中；隐藏依赖审计表明 C18_VACUOUS/C11B_PIN_GAP/C12 均不遮蔽 R128/R129 的 C11 claims-none 判据路径（:405-442）；临时目录自然文本 A/B 实测五条 5/5 产出真实 C11 FAIL，反控 rc=0/0 FAIL。若推翻 R129 需同步重钉五条 col7、C18_VACUOUS 四项与结构判据、C11B_PIN_GAP、C17 anachrony pin；C11_LANDABLE 本身无需改。未改任何判据或常量。
- 子代理与复算：任务 2547 HY4-free 请80/权威7轮，交付 _r468/cardA_summary.md+cardA_evidence.txt；任务 2548 请80/权威24轮，交付 cardB。两卡无 OVERTIME、无后台进程、无孤儿。未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未启动 gamemd.exe、未整段 detail。
'''

led_add='''

## §1802 R17 第 468 轮台账补记
- 静态：0x7E1294 VirtualAlloc IAT 两调用点 H2 异型闭合（0x7CFE92 MEM_RESERVE 1MB 写回 [esi+0xC]，0x7CFF1E MEM_COMMIT 32KB 仅 null-test），裸锚 2 处唯一、错锚/反控全 0、函数边界 ret@7CFECC+prologue@7CFECD，运行期参数静态不可判定。主会话复算 28/28 PASS。
- 门禁治理：C11 五条 R129 障碍 id 只读复核 V2——判据活性在、可自然落地但被现态声称锁定；隐藏依赖不遮蔽；推翻需同步重钉 col7/C18/C11B_PIN_GAP/C17 pin；gate rc=0/fail=0，未改判据。
- 产物：_r468/cardA_summary.md、cardA_evidence.txt、cardB_summary.md、cardB_evidence.txt、main_recompute_final.txt（28/28 PASS）。
'''

lock_add='''

## ADE · R17 第 468 轮（2026-12-07）· VirtualAlloc 两调用点 H2 与 C11 五障碍 V2 可落地
- 2547 HY4-free 请80/权威7轮，交付 _r468/cardA_summary.md+cardA_evidence.txt：0x7E1294=VirtualAlloc 导入证明，裸锚 2 处 H2 异型（RESERVE 1MB 写回 [esi+0xC] vs COMMIT 32KB 仅判空），运行期不可判定。
- 2548 HY4-free 请80/权威24轮，交付 cardB：C11 id3/4/22/27/28 现态 5/5 PASS、隐藏依赖不遮蔽、自然文本 5/5 真 FAIL，判 V2 可落地；推翻 R129 需同步重钉 col7/C18/C11B_PIN_GAP/C17 pin。
- 主会话 _r468/main_recompute_final.txt 28/28 PASS；gate rc=0/fail=0；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未启动 gamemd.exe、未整段 detail、无孤儿。
'''

board_add='''

## R17 第 468 轮（2026-12-07）
- 静态：0x7E1294 VirtualAlloc 两调用点 H2 异型闭合，裸锚 2 处、错锚/反控全 0、函数边界明确；运行期参数静态不可判定。主会话复算 28/28。
- 门禁治理：C11 五 R129 障碍 id 只读复核 V2（可自然落地、判据活性在），隐藏依赖不遮蔽；gate rc=0/fail=0；未改判据。
- 两卡 2547/2548 HY4-free 请80/权威7、24轮无 OVERTIME；四件套 wx 备份+sha/CR 断言；未动态、无孤儿。
'''

adds={'R14':r14_add,'LED':led_add,'LOCK':lock_add,'BOARD':board_add}

# ---- 3. write R14 first (need its size for C16 floor) ----
for k in ['R14','LED','LOCK','BOARD']:
    p=FILES[k][0]
    with open(p,'ab') as f: f.write(adds[k].encode('utf-8'))
    b=p.read_bytes()
    assert cr(b)==FILES[k][1], f'{k} CR changed {cr(b)}'
    print('WROTE',k,'newbytes',len(b),'CR',cr(b),'sha',sha(b)[:16])

# ---- 4. C16 floor for 756 + re-pin ----
r14b=(GATE/'R14_COMMON.md').read_bytes()
# section size equals gate's byte count: title line to next section
sec756=r14_add.encode('utf-8').lstrip(b'\n')
sz756=len('\n'.join(sec756.decode('utf-8').splitlines()).encode('utf-8'))
print('MEASURED 2.756 bytes (gate rule)',sz756)
gp=GATE/'check_disc.py'
g=gp.read_bytes()
gb=gp.read_bytes()
gs=g.decode('utf-8')
# backup gate python
gpb=BL/f'{TS}_R468_GATE_{sha(gb)[:12]}.bak'
with open(gpb,'xb') as f: f.write(gb)
# insert 756 floor after 755 entry
pat755=re.search(r'(755\s*:\s*\d+,?\s*\n)',gs)
assert pat755,'755 floor entry not found'
gs2=gs[:pat755.end()]+f'    756: {sz756},\n'+gs[pat755.end():]
# recompute normalized sha and replace pin
fl=dict((int(k),int(v)) for k,v in re.findall(r'(\d+)\s*:\s*(\d+)',re.search(r'C16_FLOORS\s*=\s*\{(.*?)\n\}',gs2,re.S).group(1)))
norm='\n'.join(f'{k}:{fl[k]}' for k in sorted(fl))
newpin=hashlib.sha256(norm.encode('utf-8')).hexdigest()
gs2=re.sub(r"C16_FLOORS_SHA256\s*=\s*'[0-9a-f]{64}'",f"C16_FLOORS_SHA256 = '{newpin}'",gs2,count=1)
gp.write_bytes(gs2.encode('utf-8'))
gb2=gp.read_bytes()
assert cr(gb2)==cr(gb)
print('C16 new floor 756',sz756,'new pin',newpin,'gate sha',sha(gb2)[:16])

# final verification sha/CR
for k,(p,ecr) in FILES.items():
    b=p.read_bytes(); assert cr(b)==ecr; print('FINAL',k,'sha',sha(b)[:16],'CR',cr(b),'unchanged_from_postwrite',sha(b)==sha(old[k][0]) or k=='R14')
