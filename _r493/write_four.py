#!/usr/bin/env python3
"""R493 disciplined four-piece append with wx backups, sha/CR asserts and readback."""
import hashlib, os
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK = Path('/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE')
STAMP = '20261207_R493_FINAL'

def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def load(p: Path) -> bytes:
    return p.read_bytes()

def backup(name: str, blob: bytes):
    path = BAK / f'{STAMP}_{name}.bak'
    with path.open('xb') as f:
        f.write(blob)
    assert load(path) == blob
    print('BACKUP', path)

def write_checked(path: Path, old: bytes, new: bytes, tag: str, expect_cr: int, lf_only=False):
    cur = load(path)
    assert sha(old) == sha(cur), f'concurrent modification: {path}'
    assert old.count(b'\r') == expect_cr, (path, 'old CR', old.count(b'\r'))
    if lf_only:
        assert expect_cr == 0 and b'\r' not in new
    assert new.count(b'\r') == expect_cr, (path, 'new CR', new.count(b'\r'))
    backup(tag, old)
    tmp = path.with_suffix(path.suffix + '.r493tmp')
    with tmp.open('wb') as f:
        f.write(new)
    os.replace(tmp, path)
    got = load(path)
    assert got == new and sha(got) == sha(new)
    print('WROTE', path, len(old), '->', len(new), 'CR', got.count(b'\r'), 'LF', got.count(b'\n'), 'sha', sha(got)[:16])

# 1) STATUS_BOARD: 260 lines >= 260, archive first two segments R437/R438.
bp = BASE / 'STATUS_BOARD.md'
ap = BASE / 'BOARD_ARCHIVE.md'
board = load(bp)
assert board.count(b'\r') == 0 and board.count(b'\n') == 260
archive = load(ap)
assert archive.count(b'\r') == 2952
lines = board.splitlines(keepends=True)
start_r438 = next(i for i, l in enumerate(lines) if l.startswith(b'## R438'))
start_r439 = next(i for i, l in enumerate(lines) if l.startswith(b'## R439'))
assert 0 < start_r438 < start_r439
archived = b''.join(lines[:start_r439])
remaining = b''.join(lines[start_r439:])
assert archived.count(b'\n') == 8 and remaining.count(b'\n') == 252
# archive preserves CR=2952 by appending LF-only segments as-is
new_archive = archive + archived
assert new_archive.count(b'\r') == 2952
write_checked(ap, archive, new_archive, 'BOARD_ARCHIVE', 2952)

board_rec = (
"## 第 493 轮（2026-12-07）· 0x4d2db0 共享调用边与安装器入口归属\n"
"- 卡片 2624 HY4-free 请80轮/实19轮2.88分，succeeded 无 OVERTIME；产物 _r493/cardA 三件套，自带 19/19 自检。\n"
"- 主会话 _r493/main_recompute.py 独立复算 23/23 PASS：skipdata 全覆盖 lite 1,394,329 地址/68,247 直接 call；0x4d2db0 有 5 个 E8 调用者 0x4d09e7/0x4d0c92/0x4d0f81/0x4d13f1/0x4d2547，均非安装站点自身。\n"
"- 5 个调用者分散在 5 个安装器区间 [2,3,4,5,7]，段 [0,1,6] 无直接边；0x4d2db0 首 ret 0x4d2dfe，写 vtable 0x7e8bc0 而非两表常量，体内无 call。\n"
"- 判定 H1_SHARED_INITIALIZATION（共享 helper 构造）+ H3 运行期身份残差；跨八站共享未被证实。未改 EXE/FACT_INDEX/判据，无整段 detail，无孤儿。\n"
).encode()
new_board = remaining + board_rec
assert new_board.count(b'\n') <= 300 and new_board.count(b'\r') == 0
write_checked(bp, board, new_board, 'BOARD', 0, lf_only=True)

# 2) R14_COMMON section 2.781.
r14p = BASE / 'R14_COMMON.md'
r14 = load(r14p)
assert r14.count(b'\r') == 1081
assert b'## 2.781' not in r14
r14rec = (
"\n## 2.781 · R493 0x4d2db0 共享调用边和安装器入口归属（2026-12-07）\n"
"游戏代码问题：八个表安装器内部反复调用的 0x4d2db0 是跨站点共享初始化，还是各安装器函数的局部工具。区分观察：全 .text 直接 E8 调用者数与区间分布、0x4d2db0 函数体是否写两表常量、调用者是否为安装站点自身。\n"
"实测：EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，8/8 安装器 disp0=0x7e8b38、disp4=0x7e8b1c 锚点一致；skipdata 全覆盖 .text lite 扫描 1,394,329 地址、68,247 直接 call，0x4d2db0 精确 E8 入站 5：0x4d09e7/0x4d0c92/0x4d0f81/0x4d13f1/0x4d2547，E8 字节核验 5/5，均非安装站点。\n"
"五调用者落在安装器区间 [2,3,4,5,7]，距最近站点 31/32/36/29/21 字节；区间 [0,1,6] 无直接边。0x4d2db0 首个 ret 在 0x4d2dfe（体 79 字节），mov esi,ecx 取 this，栈参 [esp+0x10]/[esp+0x14]，写 vtable 0x7e8bc0 与 disp4/8/0c/0d；函数体不含 0x7e8b38/0x7e8b1c，也无 call。\n"
"结论：0x4d2db0 是多个安装器函数共享的 helper 对象构造体，不是写两表常量的安装器本体；按卡判据 H1 支持（>=3 调用者、>=3 区间、非站点自身），但仅 5/8 区间有直接边，跨八站共享未证，运行期对象同一性留 win-main。反控错锚+1/+2/last01/deadbeef 全 0，主会话规则 D 复算 23/23 PASS。\n"
).encode()
new_r14 = r14 + r14rec
write_checked(r14p, r14, new_r14, 'R14_COMMON', 1081)

# 3) GOAL ledger section 1827.
ledp = Path('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md')
led = load(ledp)
assert led.count(b'\r') == 337
assert b'## \xc2\xa71827' not in led
ledrec = (
"\n## §1827 · R493 0x4d2db0 共享调用边取证\n"
"- 任务 2624（HY4-free，请80/实19轮2.88分，无 OVERTIME）交付 _r493/cardA 的 forensic.py/evidence.json/summary.md，卡内自检 19/19。\n"
"- 主会话 _r493/main_recompute.py 23/23 PASS：0x4d2db0 五个 E8 调用者在五个不同安装器区间，均非安装站点自身；3/8 区间无直接边。\n"
"- 0x4d2db0 首 ret 0x4d2dfe，this 来自 ecx，写 vtable 0x7e8bc0，不写 0x7e8b38/0x7e8b1c；判共享 helper 构造 + H3 运行期身份残差，跨八站共享未证。\n"
"- 未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_led = led + ledrec
write_checked(ledp, led, new_led, 'LEDGER', 337)

# 4) LEAD_LOCK AED section for R493.
lockp = Path('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK')
lock = load(lockp)
assert lock.count(b'\r') == 137
assert b'## AED \xc2\xb7 R17 \xe7\xac\xac 493 \xe8\xbd\xae' not in lock
lockrec = (
"\n## AED · R17 第 493 轮（2026-12-07）· 0x4d2db0 共享调用边与安装器入口归属\n"
"- 卡片 2624 HY4-free 请80轮/实19轮2.88分，succeeded 无 OVERTIME；产物 _r493/cardA，卡内自检 19/19。\n"
"- 主会话复算 _r493/main_recompute.py 23/23 PASS：skipdata lite 扫描 1,394,329 地址/68,247 直接 call；0x4d2db0 五个 E8 调用者分布五个安装器区间 [2,3,4,5,7]，非站点自身，区间 [0,1,6] 无直接边。\n"
"- 0x4d2db0 首 ret 0x4d2dfe，this 由 ecx 传入，写 vtable 0x7e8bc0，不写两表常量；H1 共享 helper 构造成立，跨八站共享与运行期对象同一性未证。\n"
"- 看板先归档 R437/R438 两段后追加，最终 257 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n"
).encode()
new_lock = lock + lockrec
write_checked(lockp, lock, new_lock, 'LEAD_LOCK', 137)
print('FOUR_PIECE_R493_DONE')
