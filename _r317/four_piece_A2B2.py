#!/usr/bin/env python3
"""R317 A2/B2 four-piece append with wx backups, CR assertions, one-shot write, readback."""
import hashlib, os, re
from pathlib import Path
from datetime import datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BAK = ROOT / 'R17_LEAD_BASELINE'
R14 = ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md'
LED = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH = ROOT / 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

EXPECT_CR = {'R14': 1081, 'LED': 337, 'LOCK': 137, 'BOARD': 0, 'ARCH': 2952}
PATHS = {'R14': R14, 'LED': LED, 'LOCK': LOCK, 'BOARD': BOARD, 'ARCH': ARCH}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cr(b):
    return b.count(b'\r')

# ---- pre-state ----
pre = {k: PATHS[k].read_bytes() for k in PATHS}
for k, b in pre.items():
    assert cr(b) == EXPECT_CR[k], f'{k} pre CR {cr(b)} != {EXPECT_CR[k]}'

stamp = datetime.now().strftime('%Y%m%dT%H%M%S')
backups = {}
for k, b in pre.items():
    tag = {'R14':'R317B2_R14','LED':'R317B2_LED','LOCK':'R317B2_LOCK','BOARD':'R317B2_BOARD','ARCH':'R317B2_ARCH'}[k]
    name = f'{stamp}_{tag}_{sha(b)[:12]}.bak'
    p = BAK / name
    with open(p, 'xb') as f:   # wx-equivalent exclusive create
        f.write(b)
    backups[k] = p
    assert sha(p.read_bytes()) == sha(b), f'backup {k} mismatch'

# ---- new content (LF only) ----
R14_ADD = """

## 2.564 R317 A2/B2 static: read-only globals and callee body semantics
Q1 H2: no decoded write exists for the size global 0x87cba0 or the private-table bound globals 0x87cb98 and 0x87cb9c. Exact-token rows are 0x87cba0=2 (both push reads at 0x7d4892/0x7d48a9), 0x87cb98=4 and 0x87cb9c=4 (all mov reads in the 0x7d4a10 and 0x7d58f0 bodies); zero writer rows and zero aligned pointer initializers in .data/.rdata. Disk dwords are 0x87cb98=0x3, 0x87cb9c=0x7, 0x87cba0=0x78 and 0x87cba4=0xa; the 0x78 size equals 10 records times the 12-byte stride.
Q2 H2 overall: the 0x7d0a20 block copy is confirmed by its own body (4 rep movsd rows, first at 0x7d0a53, with [ebp+8] dest, [ebp+0xc] src, [ebp+0x10] size), but the 0x7c9430 allocator is only a six-row thunk pushing global 0xb782c4 and the size then calling 0x7c9442, with no in-body allocator import. Fake token 0x7d0a21 has zero operand rows under the published predicate; the executor NEG-B1 FAIL was an address-row predicate artifact resolved by lead rule-D.
Free executors 1883 and 1884 delivered H2/H2 and H2 with per-callee H2/H1; free auditor 1885 pending at evidence write. Lead rule-D reproduced three hashes, 1392706 rows, all token counts, writer classes, xref counts 54/11, strict bodies 6/121, rep rows, aligned pointer scan, PE anchors, eight controls and token self-test. No game launch, no whole-text detail, no dynamic values, no gate or FACT_INDEX change. Evidence _r317/EVIDENCE_R317_A2B2.md.
"""

LED_ADD = """

## §1614 R317 A2/B2 static: read-only globals and callee body semantics
Q1 H2: 0x87cba0, 0x87cb98 and 0x87cb9c are read-only in the static corpus: exact-token rows 2/4/4, all readers, zero writers, zero aligned pointer initializers. Disk dwords 0x3/0x7/0x78 with count 0xa at 0x87cba4; size 0x78 equals 10 times the 12-byte record stride. Q2 H2: 0x7d0a20 is a confirmed block copy (4 rep movsd rows, stack argument setup), while 0x7c9430 is a six-row thunk through 0xb782c4 into 0x7c9442 and does not meet the strict in-body allocator criterion. Free executors 1883 and 1884, free auditor 1885; lead rule-D reproduced all numbers, controls and self-test and resolved the executor fake-token predicate artifact. Evidence _r317/EVIDENCE_R317_A2B2.md.
"""

LOCK_ADD = """

AAE · R317 A2/B2 static closure. Q1 H2: the size global 0x87cba0 and the private-table bound globals 0x87cb98 and 0x87cb9c have no static writers; exact-token rows 2/4/4 are all readers, fake tokens zero, aligned pointer scan zero, disk dwords 0x78/0x3/0x7 with count 0xa at 0x87cba4, and 0x78 equals 10 times the 12-byte stride. Q2 H2 overall: 0x7d0a20 is a confirmed block copy with four rep movsd rows and stack argument setup, but 0x7c9430 is a six-row thunk pushing 0xb782c4 and the size before calling 0x7c9442, so the strict in-body allocator criterion is not met. Free executors 1883 and 1884 and free auditor 1885; lead rule-D reproduced three hashes, 1392706 rows, all token counts, writer classes, xref counts 54/11, strict bodies 6/121, PE anchors, eight controls and token self-test, and resolved the 0x7d0a21 address-row versus operand-token predicate artifact. No game launch, no whole-text detail, no dynamic values, no gate or FACT_INDEX change. Evidence _r317/EVIDENCE_R317_A2B2.md.
"""

BOARD_ADD = """
=== R317 A2/B2 (2026-12-05) gamemd.exe 静态：只读全局与 callee 体语义 ===
- 两问：0x87cba0/0x87cb98/0x87cb9c 是否有静态写者；0x7c9430/0x7d0a20 是否按本体语义为分配器与块拷贝。判词 H2/H2。
- 规则 D：三全局 exact-token 行 2/4/4 全为读，零写者，对齐指针扫描零命中；盘上 dword 0x78/0x3/0x7，计数 0xa 于 0x87cba4，0x78 等于 10 乘 12 字节步长。0x7d0a20 四行 rep movsd 且栈参 [ebp+8]/[ebp+0xc]/[ebp+0x10] 为 dest/src/size；0x7c9430 仅六行 thunk，push 0xb782c4 与 size 后 call 0x7c9442，体内无分配器导入。伪 token 0x7d0a21 操作数零行，执行卡 NEG-B1 FAIL 系地址行口径差异。
- 免费执行 1883、1884 交付 H2/H2 与 H2（callee H2/H1）；免费审计 1885 证据写入时仍在跑。主会规则 D 复算三哈希、1392706 行、全部计数、xref 54/11、体 6/121、PE 锚点、八项控制与 token 自测。
- 看板先归档最早两段后追加本条，行数 <= 300，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317_A2B2.md。
"""

def b(s):
    return s.encode('utf-8')

# ---- board archiving: move earliest 2 round blocks to archive ----
board_text = pre['BOARD'].decode('utf-8')
lines = board_text.splitlines(keepends=True)
hdr_idx = [i for i, ln in enumerate(lines) if ln.startswith('## 第 ')]
assert len(hdr_idx) >= 3, 'not enough board round blocks to archive 2'
cut = hdr_idx[2]  # first two blocks are lines[:cut]
archived = ''.join(lines[:cut])
board_remaining = ''.join(lines[cut:])

# ---- one-shot writes ----
new = {
    'R14': pre['R14'] + b(R14_ADD),
    'LED': pre['LED'] + b(LED_ADD),
    'LOCK': pre['LOCK'] + b(LOCK_ADD),
    'BOARD': b(board_remaining) + b(BOARD_ADD),
    'ARCH': pre['ARCH'] + b(archived),
}
for k in PATHS:
    with open(PATHS[k], 'wb') as f:
        f.write(new[k])

# ---- readback verification ----
report = {}
for k in PATHS:
    rb = PATHS[k].read_bytes()
    report[k] = {
        'cr': cr(rb), 'cr_ok': cr(rb) == EXPECT_CR[k],
        'lf': rb.count(b'\n'), 'bytes': len(rb),
        'sha': sha(rb)[:16],
        'changed': rb != pre[k],
    }
board_lines = report['BOARD']['lf']
report['BOARD']['lines_le_300'] = board_lines <= 300
report['ARCH']['archived_lines'] = archived.count('\n')
report['backups'] = {k: str(v) for k, v in backups.items()}

ok = all(v['cr_ok'] and v['changed'] for v in report.values() if isinstance(v, dict) and 'cr_ok' in v) and report['BOARD']['lines_le_300']
print('OK' if ok else 'FAIL')
import json
print(json.dumps(report, indent=2, ensure_ascii=False))
assert ok, 'four-piece readback verification failed'
