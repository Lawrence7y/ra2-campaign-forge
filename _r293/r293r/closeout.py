#!/usr/bin/env python3
# R293R closeout: C16b gate re-pin and four-piece append under exclusive-backup discipline.
# Run ONCE, after all evidence and audit are final.
from pathlib import Path
import hashlib, re, subprocess, datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14'
BL = BASE / 'R17_LEAD_BASELINE'
BL.mkdir(exist_ok=True)
FILES = {
    'R14_COMMON': BASE / 'R14_COMMON.md',
    'GOAL': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
    'LEAD_LOCK': ROOT / 'lead/LEAD_LOCK',
    'STATUS_BOARD': BASE / 'STATUS_BOARD.md',
    'CHECK_DISC': BASE / 'check_disc.py',
}
EXPECT_CR = {'R14_COMMON': 1081, 'GOAL': 337, 'LEAD_LOCK': 137, 'STATUS_BOARD': 0}
stamp = datetime.datetime.now().strftime('%Y%m%d%H%M%S%f')

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

backups = {}
for k, p in FILES.items():
    b = BL / f'R293R_{k}_{stamp}.bak'
    with b.open('xb') as f:
        f.write(p.read_bytes())
    backups[k] = b
for k, exp in EXPECT_CR.items():
    assert backups[k].read_bytes().count(b'\r') == exp, (k, 'unexpected CR')

# ---- section body for R14_COMMON 2.389 ----
sec = '''
## 2.389（R293R：0x7eed20 构造链与 +0x38 pointee 虚调用）
EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，insn.tsv=1392706 行升序。
ConA：0x5d8713 所在函数入口 0x5d86d0（前 ret 0x5d86c8、五 nop），首 ret 0x5d872a，27 条指令；0x5d86eb 的 0x7eed40 安装与 0x5d8713 的 0x7eed20 安装同属该函数。分支 0x5d86f1 je 与 0x5d86fe jmp 汇聚。分配路径 test ecx,ecx → je 0x5d8700 → shl eax,2 → push eax → call 0x7c8e17 → add esp,4。交叉引用 TSV call 唯一在 0x5d7d08，jmp 0；原始 .text E8 唯一在 0x5d7d08 字节 e8c3090000；4 字节字面量 0 次。symbols 007EED20 七槽匹配 DynamicVectorClass<MultiplayerGameMode *>，007EED40 七槽匹配 VectorClass<MultiplayerGameMode *>。
ConB：析构 0x5d5d59=8b4e38、0x5d5d5c=3bcb、0x5d5d5e=7406、0x5d5d60=8b11、0x5d5d62=6a01、0x5d5d64=ff12；分支目标 0x5d5d66。元素循环 0x5d5d40/42/44 同形态；loop bound [esi+0x18]。RTTI 0x7eed1c COL=0x806f28 TD=0x8307f0 名串 DynamicVectorClass@@@@；0x7eed3c COL=0x806f58 TD=0x8307b8 名串 VectorClass@@@@；两槽 0 不同，析构字节不可静态择一。TSV +0x38 操作数 1242（mov 967/call 125）；严格三指令 vptr 形态四处 0x490556/0x5d5d59/0x5d7f56/0x5f1966。
task 1186 hy4flash-free 申请 80 实跑 16 轮无 OVERTIME 35 PASS；1187 申请 80 实跑 25 轮 OVERTIME 42 PASS；审计 1188 申请 50 轮交付 13 CONFIRMED/3 PARTIAL/0 REFUTED，三条 PARTIAL 均为主会话提问侧措辞偏差，复算后卡片结论成立；主会话复算 48+12 PASS/0 FAIL。运行期地址、shl 实参语义、pointee 动态类型留 win-main。证据 _r293/r293r/EVIDENCE_R293R.md。
'''

def append_lf(p, text, key):
    old = p.read_bytes()
    assert sha(p) == sha(backups[key]), key
    assert old.count(b'\r') == EXPECT_CR.get(key, -1) if key in EXPECT_CR else True
    data = old + text.encode('utf-8')
    p.write_bytes(data)
    assert p.read_bytes() == data, key

# R14_COMMON
append_lf(FILES['R14_COMMON'], sec, 'R14_COMMON')

# Recompute section bodies after append, then re-pin all 376..389 into C16_FLOORS.
rc = FILES['R14_COMMON'].read_text()
ms = list(re.finditer(r'(?m)^##\s+2\.(\d+)\b', rc))
sizes = {}
for i, m in enumerate(ms):
    start = m.start()
    end = ms[i + 1].start() if i + 1 < len(ms) else len(rc)
    sizes[int(m.group(1))] = len(rc[start:end].encode('utf-8'))

gd = FILES['CHECK_DISC'].read_text()
mt = re.search(r'C16_FLOORS\s*=\s*\{(.*?)\n\}', gd, re.S)
floors = {int(a): int(b) for a, b in re.findall(r'(\d+):\s*(\d+)', mt.group(1))}
for n in range(376, 390):
    assert n in sizes, (n, 'missing section')
    floors[n] = sizes[n] // 2
norm = '\n'.join('%d:%d' % (k, floors[k]) for k in sorted(floors))
new_sha = hashlib.sha256(norm.encode('utf-8')).hexdigest()
# Replace table and pin atomically.
new_body = '\n'.join('    %d: %d,' % (k, floors[k]) for k in sorted(floors))
new_gd = gd[:mt.start()] + 'C16_FLOORS = {\n' + new_body + '\n}' + gd[mt.end():]
old_pin = re.search(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'", new_gd)
assert old_pin
new_gd = new_gd.replace(old_pin.group(0), "C16_FLOORS_SHA256 = '" + new_sha + "'", 1)
FILES['CHECK_DISC'].write_text(new_gd, newline='\n')
assert FILES['CHECK_DISC'].read_text() == new_gd

# GOAL ledger paragraph
goal_sec = '''
## §1442（R293R）
0x7eed20 构造链入口 0x5d86d0/首 ret 0x5d872a，唯一调用方 0x5d7d08，分配路径 shl eax,2/push eax/call 0x7c8e17；0x7eed40 同函数同族。析构 +0x38 pointee 首 dword 虚调用序列 8b4e38/8b11/ff12，RTTI 两候选 slot0 不同，静态不可择一。TSV +0x38 操作数 1242，严格三指令 vptr 形态四处。task 1186/1187 hy4flash-free 16/25 轮（1187 OVERTIME）35/42 PASS，审计 1188 13 CONFIRMED/3 PARTIAL/0 REFUTED（PARTIAL 为提问侧措辞），主会话 48+12 PASS。运行期值须 win-main；门禁 C16b 重钉 376..389。证据 _r293/r293r/EVIDENCE_R293R.md。
'''
append_lf(FILES['GOAL'], goal_sec, 'GOAL')

# LEAD_LOCK next segment (SQU -> SQu? use next letter segment SRR)
lock_sec = '''
=== R293R (R293 轮，SRR) ===
**A 两问两判据.** 问一 0x5d8713 构造链边界/调用方/分配族，判据为最近 ret、TSV+E8 双证、call 窗口；问二 +0x38 pointee 虚调用能否锁定 RTTI，判据为逐字节数据流、全局形态计数、slot0 对比。结论：入口 0x5d86d0、首 ret 0x5d872a、唯一调用方 0x5d7d08、分配 shl eax,2/push eax/call 0x7c8e17；析构 vptr 两候选 slot0 不同，静态不可择一。
**B 实证.** 0x5d86eb/0x5d8713 同函数内写 0x7eed40/0x7eed20 到 [esi+0]；析构 8b4e38/3bcb/7406/8b11/6a01/ff12→0x5d5d66；RTTI 0x806f28/8307f0 与 0x806f58/8307b8；TSV +0x38 操作数 1242（mov 967/call 125），严格 vptr 形态四处 490556/5d5d59/5d7f56/5f1966。
**C 审计与订正.** task 1186 实跑 16 轮无 OVERTIME 35 PASS，1187 实跑 25 轮 OVERTIME 42 PASS；审计 1188 13 CONFIRMED/3 PARTIAL/0 REFUTED，三条 PARTIAL 为提问侧措辞偏差（两分配族/名串后缀/复算文件口径），主会话逐项复算后卡片结论成立；主会话 48+12 PASS/0 FAIL。1187 脚本两处缺陷由主会话修复后单遍通过。
**D 未取得.** 运行期分配地址、shl 实参语义、pointee 动态类型须 win-main；门禁 C16b 重钉 376..389，台账 F24/F29/F23/F35。证据 _r293/r293r/EVIDENCE_R293R.md。
'''
old = FILES['LEAD_LOCK'].read_bytes()
assert sha(FILES['LEAD_LOCK']) == sha(backups['LEAD_LOCK'])
new = old + lock_sec.encode('utf-8')
FILES['LEAD_LOCK'].write_bytes(new)
assert FILES['LEAD_LOCK'].read_bytes() == new

# STATUS_BOARD
board_sec = '''
## R293R（2026-12-02）· 0x7eed20 构造链 + +0x38 pointee 虚调用
- 两问：0x5d8713 构造链边界/调用方/分配族；+0x38 pointee 虚调用能否静态锁定 RTTI。判据为最近 ret、TSV+E8 双证、call 窗口、逐字节数据流与 slot0 对比。
- 入口 0x5d86d0、首 ret 0x5d872a、27 指令；0x5d86eb/0x5d8713 同函数。唯一调用方 0x5d7d08；分配 shl eax,2/push eax/call 0x7c8e17。symbols 007EED20/007EED40 两类七槽。
- 析构 8b4e38/3bcb/7406/8b11/6a01/ff12→0x5d5d66；元素循环同形态。RTTI 两候选 slot0 不同，静态不可择一；TSV +0x38 操作数 1242，严格 vptr 形态四处。
- 子代理 1186 16 轮无 OVERTIME 35 PASS，1187 25 轮 OVERTIME 42 PASS；审计 1188 13 CONFIRMED/3 PARTIAL/0 REFUTED（提问侧措辞），主会话 48+12 PASS/0 FAIL。
- 未取得：运行期地址/动态类型须 win-main；门禁 C16b 重钉 376..389，台账 F24/F29/F23/F35。证据 _r293/r293r/EVIDENCE_R293R.md。
'''
append_lf(FILES['STATUS_BOARD'], board_sec, 'STATUS_BOARD')

# verify invariants
for k, exp in EXPECT_CR.items():
    assert FILES[k].read_bytes().count(b'\r') == exp, (k, 'CR changed')
assert FILES['STATUS_BOARD'].read_bytes().count(b'\n') + 1 <= 300
# re-run gate
r = subprocess.run(['python3', 'check_disc.py'], cwd=BASE, capture_output=True, text=True)
(P_HOLDER := ROOT / '_r293/r293r/closeout_check.txt').write_text(r.stdout + '\nEXIT=%d\n' % r.returncode)
print('GATE_EXIT', r.returncode)
for line in r.stdout.splitlines()[-12:]:
    print(line)
for k in FILES:
    print(k, 'sha', sha(FILES[k])[:16], 'backup', sha(backups[k])[:16])
