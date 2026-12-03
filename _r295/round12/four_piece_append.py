#!/usr/bin/env python3
# R295 round12 four-piece append with strict write discipline. No backticks in appended text.
import hashlib, pathlib, datetime
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
R14 = ROOT/'lead/next_re_20261117_r14/R14_COMMON.md'
GOAL = ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT/'lead/LEAD_LOCK'
BOARD = ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH = ROOT/'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
FILES = [('R14', R14, 1081), ('GOAL', GOAL, 337), ('LOCK', LOCK, 137), ('BOARD', BOARD, 0), ('ARCHIVE', ARCH, 2952)]

def sha(b): return hashlib.sha256(b).hexdigest()

def snapshot(path, key, exp_cr):
    data = path.read_bytes()
    assert data.count(b'\r') == exp_cr, (key, 'CR pre', data.count(b'\r'), exp_cr)
    backup = BASE / ('%s.r295r12.%s.bak' % (key, STAMP))
    with backup.open('xb') as f:
        f.write(data)
    assert backup.read_bytes() == data and sha(backup.read_bytes()) == sha(data)
    return data, backup

# Archive the first two board sections before appending the new board record.
bdata, barc = snapshot(BOARD, 'BOARD_PREARCHIVE', 0)
adata, aarc = snapshot(ARCH, 'ARCHIVE_PREARCHIVE', 2952)
text = bdata.decode('utf-8')
heads = [i for i, l in enumerate(text.splitlines(keepends=True)) if l.startswith('## ')]
assert len(heads) >= 3
cut = heads[2]
block = ''.join(text.splitlines(keepends=True)[:cut])
remaining = ''.join(text.splitlines(keepends=True)[cut:])
assert block.startswith('## R293AO') and remaining.startswith('## R293AQ')
assert b'\r' not in block.encode('utf-8') and b'\r' not in remaining.encode('utf-8')
newh = adata.decode('utf-8') + '\n' + block.rstrip('\n') + '\n'
ARCH.write_bytes(newh.encode('utf-8'))
BOARD.write_bytes(remaining.encode('utf-8'))
check_arch = ARCH.read_bytes(); check_board = BOARD.read_bytes()
assert check_arch.count(b'\r') == 2952 and check_board.count(b'\r') == 0
assert check_arch[:len(adata)].decode('utf-8', 'replace') == adata.decode('utf-8', 'replace')
assert check_board.decode('utf-8') == remaining
report = [('ARCHIVE_2_SECTIONS', len(block.encode('utf-8')), sha(adata)[:12], sha(check_arch)[:12], str(aarc)),
          ('BOARD_TRIM', len(remaining.encode('utf-8')), sha(bdata)[:12], sha(check_board)[:12], str(barc))]

adds = {
 'R14': ('\n## 2.458 R295 round12 static: shared slot bodies are leaf code and call-graph H1\n\n'
   'Question: do the eight round11 shared slot functions contain real instruction-boundary E8/E9 calls to shared helpers. '
   'Verdict H1: all eight bodies are leaf code with zero instruction-boundary calls, and the audit adds that no body byte is 0xE8 or 0xE9. '
   'The real call at 0x5d0626 in the non-slot control 0x5d0611 targets 0x7c8b3d, proving detector sensitivity. '
   'Field offsets ecx +0/+4/+8 and esp argument slots are recoverable but no shared internal callee exists. '
   'Final ret corrections: 0x5d07f0 0x5d083f, 0x5d0ae0 0x5d0b1b, 0x5d0d40 0x5d0d7b, 0x5d1460 0x5d149b; '
   'complete-body counts 41/31/31/31; tails contain no calls. The 533 prose figure is not reproducible: lead measured 475 in eight 4KB windows, '
   '59 in the control window, 534 for their sum. Accessor windows are 11 bytes and comparison windows 52 bytes. '
   'Free exec #1460 41 turns 333 seconds and #1461 53 turns 468 seconds with no OVERTIME; audit #1462 31 turns 829 seconds with OVERTIME note. '
   'Lead recompute 41 PASS 1 FAIL where the only FAIL is SUMMARY_B stale self-sha, plus 28 PASS 0 FAIL on audit claims. '
   'Evidence _r295/round12/EVIDENCE_R295_ROUND12.md. Gate and FACT_INDEX untouched.\n').encode('utf-8'),
 'GOAL': ('\n## §1508 R295 round12：共享槽函数体无内部共享调用\n\n'
   'R295 round12 静态本体：八个共享槽函数体在指令边界与原始字节层面均无 E8/E9 调用，HELPER_VERDICT 与 CALLGRAPH_VERDICT 均为 H1。'
   '字段偏移可读但无共享 callee；0x5d0611 到 0x7c8b3d 的真实调用作为灵敏度正控。'
   '审计确认四个函数 final ret 应为 0x5d083f/0x5d0b1b/0x5d0d7b/0x5d149b，完整体指令数 41/31/31/31；'
   'SUMMARY_A 的 533 无法复现，实测八窗 475、控制窗 59、合计 534；SUMMARY_B 自哈希过期。'
   'free #1460/#1461 与 audit #1462 均完成，主会话两轮复算 41/1 与 28/0。证据 _r295/round12/EVIDENCE_R295_ROUND12.md。\n').encode('utf-8'),
 'LOCK': ('\nWW · R295 第十二轮静态收口. 八个共享槽函数 0x5d05f0/0x5d0660/0x5d06c0/0x5d07e0/0x5d07f0/0x5d0ae0/0x5d0d40/0x5d1460 '
   '体内零 E8/E9，亦无任何 0xE8/0xE9 字节，故不存在共享内部 helper 调用图；字段偏移 ecx +0/+4/+8 可读但不升级为对象字段。'
   '正控 0x5d0626 调 0x7c8b3d，0x528c13 调 0x7b5440；23 张七槽表配对与第四兄弟 0x7eeaf4 均保持。'
   '审计精度订正：四个最终 ret 为 0x5d083f/0x5d0b1b/0x5d0d7b/0x5d149b，完整体 41/31/31/31，533 口径不可复现（八窗 475、控制窗 59、合计 534），SUMMARY_B 自哈希过期。'
   'free #1460 41轮/#1461 53轮无 OVERTIME，audit #1462 31轮 829 秒带 OVERTIME；主会话复算 41/1 与 28/0。'
   '证据 _r295/round12/EVIDENCE_R295_ROUND12.md。门禁与 FACT_INDEX 不动，运行期调用留 win-main。\n').encode('utf-8'),
 'BOARD': ('## R295-round12（2026-12-03）· 静态本体：共享槽函数体无内部共享调用\n\n'
   '- 待答问题：八个共享槽函数是否有真实指令边界 E8/E9 调用与共享 helper；判据为完整函数体解码与窗口原始字节的对照。\n'
   '- 主会话复算：八函数体内零 E8/E9 字节、零边界调用，HELPER_VERDICT 与 CALLGRAPH_VERDICT 均 H1；字段偏移可读但不是共享调用图。'
   '审计订正四个最终 ret 与完整体指令数 41/31/31/31，533 口径不可复现，SUMMARY_B 自哈希过期；lead 41/1 与 28/0。\n'
   '- free #1460 41轮333秒/#1461 53轮468秒无 OVERTIME；audit #1462 31轮829秒带 OVERTIME 注记。'
   '先归档最早两段至 BOARD_ARCHIVE，四件套写入后行数不超过 300。门禁/FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round12/EVIDENCE_R295_ROUND12.md。\n').encode('utf-8'),
}

for key, path, exp_cr in [('R14', R14, 1081), ('GOAL', GOAL, 337), ('LOCK', LOCK, 137)]:
    data, backup = snapshot(path, key, exp_cr)
    new = data + adds[key]
    path.write_bytes(new)
    back = path.read_bytes()
    assert sha(back[:len(data)]) == sha(data)
    assert back[len(data):] == adds[key]
    assert back.count(b'\r') == exp_cr
    report.append((key, sha(data)[:12], sha(back)[:12], exp_cr, back.count(b'\n'), str(backup)))

# Final board append after trimming.
bpre = BOARD.read_bytes(); bsha = sha(bpre)
assert bpre.count(b'\r') == 0
assert bpre.count(b'\n') + adds['BOARD'].count(b'\n') <= 300
bbackup = BASE / ('BOARD.r295r12.posttrim.%s.bak' % STAMP)
with bbackup.open('xb') as f: f.write(bpre)
assert sha(bbackup.read_bytes()) == bsha
BOARD.write_bytes(bpre + adds['BOARD'])
bback = BOARD.read_bytes()
assert sha(bback[:len(bpre)]) == bsha and bback[len(bpre):] == adds['BOARD']
assert bback.count(b'\r') == 0
report.append(('BOARD_APPEND', bsha[:12], sha(bback)[:12], 0, bback.count(b'\n'), str(bbackup)))

for r in report: print('PASS', *r)
print('FOUR_PIECE_APPEND_R12_OK')
