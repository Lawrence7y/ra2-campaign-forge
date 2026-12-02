#!/usr/bin/env python3
"""R293S closeout: four-piece append and C16b re-pin under exclusive-backup discipline."""
from pathlib import Path
import hashlib
import re
import subprocess
import datetime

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


# Exclusive unique backups first.
backups = {}
for k, p in FILES.items():
    b = BL / ('R293S_%s_%s.bak' % (k, stamp))
    with b.open('xb') as f:
        f.write(p.read_bytes())
    backups[k] = b
for k, exp in EXPECT_CR.items():
    assert backups[k].read_bytes().count(b'\r') == exp, (k, 'unexpected CR')


def append_lf(p, text, key):
    old = p.read_bytes()
    assert sha(p) == sha(backups[key]), key
    assert old.count(b'\r') == EXPECT_CR.get(key, -1)
    data = old + text.encode('utf-8')
    p.write_bytes(data)
    assert p.read_bytes() == data, key


r14_sec = '''
## 2.390（R293S：三处 +0x38 vptr 形态站点与类归属）
EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，insn.tsv=1392706 行升序，symbols.json 988 类/954 vtable_va。
严格三指令形态四处：0x490556=8b4e38/3bcf/7406（入口 0x490490、首 ret 0x490b8a、630 指令），0x5d7f56=8b4e38/85c9/7406（入口 0x5d7f20、首 ret 0x5d7fc7、60 指令），0x5f1966=8b4e38/3bcf/7409（入口 0x5f1960、首 ret 0x5f19b9、37 指令），参考 0x5d5d59=8b4e38/3bcb/7406（入口 0x5d5d20、首 ret 0x5d5dad、55 指令）。四处 seed 均为 esi←mov esi,ecx 的入口 this，后继均有 [reg] 解引用与 ff /2 间接调用。
vtable 立即数：0x5d7f20 内 0x5d7f26 c70660ed7e00=007EED60 MultiplayerGameMode、0x5d7f86 c70754ee7e00=007EEE54 VectorClass<MultiplayerTeam>；0x5d5d20 内 0x5d5d29/0x5d5d89 同两值；0x490490 与 0x5f1960 各 0 处。0x7eee54 经 edi 写 this+8 子对象（lea edi,[esi+8] 于 0x5d7f4e/0x5d5d51），不绑定 +0x38 宿主类。调用方 TSV call 与原始 E8 双证一致：0x490490 三处、0x5d7f20 零处、0x5f1960 六处、0x5d5d20 七处。
task 1190/1191 hy4flash-free 实跑 45/41 轮无 OVERTIME，23/30 PASS；Card A 两缺陷为 vtable_va 前导零归一化漏报与 TARGETS 漏掉参考站点。审计 1192 deepseek 实跑 33 轮标 OVERTIME，120 PASS/0 FAIL，C1..C7 全 CONFIRMED；主会话 66 PASS/0 FAIL，修正审计 AF2 的放宽形态计数（主会话口径 158、连续段 57、位移恰 0x38 仍为 4）。运行期实例与动态类型须 win-main。证据 _r293/r293s/EVIDENCE_R293S.md。
'''

append_lf(FILES['R14_COMMON'], r14_sec, 'R14_COMMON')

# Re-pin C16 floors: add section 2.390 and recompute C16_FLOORS_SHA256.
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
for n in range(376, 391):
    assert n in sizes, (n, 'missing section')
    floors[n] = sizes[n] // 2
norm = '\n'.join('%d:%d' % (k, floors[k]) for k in sorted(floors))
new_sha = hashlib.sha256(norm.encode('utf-8')).hexdigest()
new_body = '\n'.join('    %d: %d,' % (k, floors[k]) for k in sorted(floors))
new_gd = gd[:mt.start()] + 'C16_FLOORS = {\n' + new_body + '\n}' + gd[mt.end():]
old_pin = re.search(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'", new_gd)
assert old_pin
new_gd = new_gd.replace(old_pin.group(0), "C16_FLOORS_SHA256 = '" + new_sha + "'", 1)
FILES['CHECK_DISC'].write_text(new_gd, newline='\n')
assert FILES['CHECK_DISC'].read_text() == new_gd

goal_sec = '''
## §1443（R293S）
三处 +0x38 vptr 形态站点 0x490556/0x5d7f56/0x5f1966 加参考 0x5d5d59 共享 8b4e38 解引用形态，入口 0x490490/0x5d7f20/0x5f1960/0x5d5d20。仅 0x5d7f20 与 0x5d5d20 安装 007EED60 MultiplayerGameMode 与 007EEE54 VectorClass<MultiplayerTeam>；后者写 this+8 子对象，不绑定 +0x38 宿主类。调用方 TSV+E8 双证 3/0/6/7。task 1190/1191 hy4flash-free 45/41 轮 23/30 PASS，审计 1192 33 轮 OVERTIME 120 PASS C1..C7 CONFIRMED，主会话 66 PASS；AF2 修正放宽形态计数 158/连续段 57、位移 0x38 恰 4。运行期须 win-main；门禁 C16b 重钉 376..390。证据 _r293/r293s/EVIDENCE_R293S.md。
'''
append_lf(FILES['GOAL'], goal_sec, 'GOAL')

lock_sec = '''
=== R293S (R293 轮，SSS) ===
**A 两问两判据.** 问一三处 +0x38 vptr 形态站点的函数边界/seed/调用方，判据为 ret+nop 定入口、TSV+E8 双证、逐指令回溯；问二 pointee 能否静态锁定 RTTI，判据为函数内 vtable_va 立即数存储及写对象偏移。结论：四处共享 8b4e38 形态，仅 0x5d7f20 与 0x5d5d20 安装可识别 vtable；0x490556/0x5f1966 seed 为入口 this 静态不可定类。
**B 实证.** 入口 0x490490/首 ret 0x490b8a/630、0x5d7f20/0x5d7fc7/60、0x5f1960/0x5f19b9/37、0x5d5d20/0x5d5dad/55。0x5d7f26 与 0x5d5d29 写 007EED60 MultiplayerGameMode；0x5d7f86 与 0x5d5d89 写 007EEE54 经 this+8 子对象。调用方双证 3/0/6/7。负控 0x5d5d3d 的 cb 是 3bcb 第二字节，假入口 0x5d5d3e。
**C 审计与订正.** task 1190/1191 hy4flash-free 45/41 轮无 OVERTIME 23/30 PASS；Card A vtable_va 前导零归一化漏报并漏参考站点。审计 1192 deepseek 33 轮 OVERTIME，120 PASS/0 FAIL，C1..C7 全 CONFIRMED；主会话 66 PASS/0 FAIL，修正 AF2 计数：放宽形态 158、0x4904a6..0x4908c8 连续段 57、位移恰 0x38 仍 4。
**D 未取得.** 运行期实例/动态类型须 win-main；门禁 C16b 重钉 376..390，台账 F24/F29/F23/F35。证据 _r293/r293s/EVIDENCE_R293S.md。
'''
old = FILES['LEAD_LOCK'].read_bytes()
assert sha(FILES['LEAD_LOCK']) == sha(backups['LEAD_LOCK'])
new = old + lock_sec.encode('utf-8')
FILES['LEAD_LOCK'].write_bytes(new)
assert FILES['LEAD_LOCK'].read_bytes() == new

board_sec = '''
## R293S（2026-12-02）· 三处 +0x38 vptr 站点与类归属
- 两问：0x490556/0x5d7f56/0x5f1966 的函数边界/seed/调用方；pointee 能否静态锁 RTTI。判据为 ret+nop、TSV+E8 双证、vtable_va 立即数存储。
- 四处严格形态含参考 0x5d5d59 均为 8b4e38 开头；入口 0x490490/0x5d7f20/0x5f1960/0x5d5d20，指令数 630/60/37/55。seed 均为入口 this。
- 仅 0x5d7f20/0x5d5d20 安装 007EED60 MultiplayerGameMode 与 007EEE54 VectorClass<MultiplayerTeam>；后者写 this+8 子对象，不绑定 +0x38 宿主。调用方双证 3/0/6/7。
- 子代理 1190/1191 实跑 45/41 轮无 OVERTIME 23/30 PASS；审计 1192 实跑 33 轮 OVERTIME 120 PASS C1..C7 CONFIRMED；主会话 66 PASS/0 FAIL，AF2 计数修正 158/57/4。
- 未取得：运行期实例/动态类型须 win-main；门禁 C16b 重钉 376..390，台账 F24/F29/F23/F35。证据 _r293/r293s/EVIDENCE_R293S.md。
'''
append_lf(FILES['STATUS_BOARD'], board_sec, 'STATUS_BOARD')

# Verify invariants.
for k, exp in EXPECT_CR.items():
    assert FILES[k].read_bytes().count(b'\r') == exp, (k, 'CR changed')
assert FILES['STATUS_BOARD'].read_bytes().count(b'\n') + 1 <= 300
r = subprocess.run(['python3', 'check_disc.py'], cwd=BASE, capture_output=True, text=True)
(ROOT / '_r293/r293s/closeout_check.txt').write_text(r.stdout + '\nEXIT=%d\n' % r.returncode)
print('GATE_EXIT', r.returncode)
for line in r.stdout.splitlines()[-12:]:
    print(line)
for k in FILES:
    print(k, 'sha', sha(FILES[k])[:16], 'backup', sha(backups[k])[:16])
