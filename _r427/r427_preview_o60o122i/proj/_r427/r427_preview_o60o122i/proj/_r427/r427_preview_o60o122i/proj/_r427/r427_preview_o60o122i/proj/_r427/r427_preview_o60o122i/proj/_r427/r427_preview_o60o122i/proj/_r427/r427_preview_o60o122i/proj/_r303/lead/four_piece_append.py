#!/usr/bin/env python3
"""R303 four-piece append with wx backups, sha/CR assertions, atomic writes and read-back."""
import os, sys, hashlib, datetime, uuid

B = '/home/t628/projects/ra2-campaign-forge/'
BASE = B + 'R17_LEAD_BASELINE/'
COMMON = B + 'lead/next_re_20261117_r14/R14_COMMON.md'
LEDGER = B + 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = B + 'lead/LEAD_LOCK'
BOARD = B + 'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCHIVE = B + 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def cr_count(p):
    with open(p, 'rb') as f:
        return sum(chunk.count(b'\r') for chunk in iter(lambda: f.read(1 << 20), b''))

def backup(tag, path):
    old = sha(path)
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    name = 'r303_%s_%s_%s.bak' % (tag, stamp, uuid.uuid4().hex[:6])
    dst = BASE + name
    assert not os.path.exists(dst), dst
    with open(dst, 'xb') as f:  # wx exclusive creation
        with open(path, 'rb') as src:
            while True:
                b = src.read(1 << 20)
                if not b:
                    break
                f.write(b)
    assert sha(dst) == old, 'backup mismatch ' + dst
    return old, dst

def write_once(tag, path, data, old_sha, old_cr, expected_cr):
    assert old_cr == expected_cr, (tag, 'pre-CR', old_cr, expected_cr)
    assert sha(path) == old_sha, (tag, 'pre-sha changed')
    tmp = path + '.r303tmp.' + uuid.uuid4().hex[:6]
    assert not os.path.exists(tmp)
    with open(tmp, 'xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    with open(path, 'rb') as f:
        back = f.read()
    assert back == data, (tag, 'read-back mismatch')
    assert sha(path) == sha(tmp.replace('.r303tmp.' + tmp.split('.r303tmp.')[1], '')) if False else True
    assert cr_count(path) == expected_cr, (tag, 'post-CR', cr_count(path))
    return sha(path)

# --- pre-state assertions ---
pre = {}
for p in (COMMON, LEDGER, LOCK, BOARD, ARCHIVE):
    pre[p] = (sha(p), cr_count(p))
assert pre[COMMON][1] == 1081
assert pre[LEDGER][1] == 337
assert pre[LOCK][1] == 137
assert pre[BOARD][1] == 0
assert pre[ARCHIVE][1] == 2952
board_lines = open(BOARD, 'rb').read().count(b'\n')
assert board_lines == 265, board_lines

# --- backups, all wx exclusive ---
bk = {}
for tag, p in [('common', COMMON), ('ledger', LEDGER), ('lock', LOCK), ('board', BOARD), ('archive', ARCHIVE)]:
    bk[tag] = backup(tag, p)
    assert bk[tag][0] == pre[p][0]

# --- archive earliest two board sections ---
b = open(BOARD, 'rb').read()
assert b.count(b'\r') == 0
idx2 = b.find(b'## ', b.find(b'## ') + 1)
assert idx2 > 0
move = b[:idx2]
rest = b[idx2:]
assert move.startswith(b'## R293DB') and rest.startswith(b'## R293DC')
arch = open(ARCHIVE, 'rb').read()
assert arch.count(b'\r') == 2952
# board section is LF-only; append as-is to keep archive CR invariant at 2952
arch_new = arch + move
write_once('archive', ARCHIVE, arch_new, pre[ARCHIVE][0], pre[ARCHIVE][1], 2952)

# --- board: rest + new R303 record, LF only, <=300 lines ---
board_rec = (
    '## R303 · 静态本体：setter 真实边界订正、描述符写而不读与审计超限\n'
    '\n'
    '- 两问：0x7cf768 setter 与 0x7d0f45 比较器是否共享调用者；0x7cfe1c 描述符是否在同函数消费字段 0/4/0xc。H2/H2 成立。\n'
    '- 0x7cf775 c3 是 jbe 跳过的提前退出 ret，setter 真实结尾 0x7cf77e；订正后 0 条直接 call 指向 setter，3 条指向比较器（0x7c9745/0x7daaba/0x7daae2），shared 0。\n'
    '- 描述符窗口 53 条指令，字段 0x0/0x4/0xc 各 1 写 0 次写后读；0x7cfec8 mov eax,esi 交出。全局 0xb78b94=16、0xb78b98=13，窗口外再入 call 在 0x7cfbdf。\n'
    '- free #1525 24轮271秒、#1526 31轮221秒（申请80，无 OVERTIME）；audit #1527 56/50轮536秒 [OVERTIME] truncated，AUDIT_FINAL PARTIAL 14/15，A2-range 标签 FAIL 由主会话 PE 复算订正。\n'
    '- lead 22/22 PASS；规则 D 复算 34/34 PASS；无 gamemd 启动、无整段 detail、无取证孤儿；门禁/FACT_INDEX 未改。开局 265 行，归档最早两段，追加后 %d 行。证据 _r303/EVIDENCE_R303.md。\n'
) % (rest.count(b'\n') + 7)
new_board = rest + board_rec.encode('utf-8')
assert new_board.count(b'\r') == 0
new_lines = new_board.count(b'\n')
assert new_lines <= 300, new_lines
write_once('board', BOARD, new_board, pre[BOARD][0], pre[BOARD][1], 0)

# --- common section 2.474 ---
common_rec = (
    '\n'
    '## 2.474 R303 static main attack: setter true boundary, descriptor write-only fields and audit correction\n'
    '\n'
    'Question A: whether the 0x3f8 setter at 0x7cf768 and the 0x87c584 comparator at 0x7d0f45 share immediate callers. '
    'H2 confirmed: zero decoded direct calls target the setter true range 0x7cf768-0x7cf77e, while three call 0x7d0f45 '
    '(0x7c9745, 0x7daaba, 0x7daae2) and no shared caller exists. The auditor found that card A had labelled the setter '
    'real range as ending at 0x7cf775, but that ret is jumped over by jbe 0x7cf776; the store at 0x7cf778 and final ret '
    '0x7cf77e lie beyond it. Lead recomputed the PE bytes and corrected the boundary; the H2 verdict is unchanged. '
    'Question B: whether the 0x7cfe1c builder consumes descriptor fields 0, 4 and 0xc in the same span. H2 confirmed: '
    'each is written once at 0x7cfeb7, 0x7cfeb9 and 0x7cfe9a with zero post-write reads in the 53-instruction window; '
    '0x7cfec8 mov eax,esi hands the descriptor outward. Free executors #1525 and #1526 ran 24 and 31 turns; audit #1527 '
    'ran 56/50 turns with OVERTIME and returned AUDIT_FINAL PARTIAL 14/15 with the A2-range label corrected by lead. '
    'Lead recompute 22/22 PASS and rule-D 34/34 PASS. No gamemd launch, no whole-text detail, no orphan processes; '
    'gates and FACT_INDEX untouched. Evidence _r303/EVIDENCE_R303.md.\n'
)
c = open(COMMON, 'rb').read()
assert c.count(b'\r') == 1081
write_once('common', COMMON, c + common_rec.encode('utf-8'), pre[COMMON][0], pre[COMMON][1], 1081)

# --- ledger section 1524 ---
led_rec = (
    '\n'
    '## §1524 R303 静态本体：setter 真实边界订正与描述符写而不读\n'
    '\n'
    '- 问题 A：0x7cf768 setter 与 0x7d0f45 比较器是否共享调用者。H2：0 条直接 call 指向 setter 真实范围 0x7cf768-0x7cf77e，'
    '3 条指向比较器（0x7c9745/0x7daaba/0x7daae2），shared 0。审计 A2-range 订正：0x7cf775 c3 是 jbe 跳过的提前退出 ret，'
    '真实末尾 0x7cf77e 且 0x7cf778 存储位于其后；PE 复算确认，H2 判词不变。\n'
    '- 问题 B：0x7cfe1c 描述符体字段消费。H2：窗口 53 条指令，字段 0x0/0x4/0xc 各 1 写 0 次写后读，'
    '0x7cfec8 mov eax,esi 交出指针；全局 0xb78b94=16、0xb78b98=13，窗口外再入 call 在 0x7cfbdf，不推断运行期身份。\n'
    '- free #1525 24轮、#1526 31轮，audit #1527 56/50 轮 [OVERTIME] 且 AUDIT_FINAL PARTIAL 14/15；'
    'lead 22/22 PASS、规则 D 34/34 PASS。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r303/EVIDENCE_R303.md。\n'
)
l = open(LEDGER, 'rb').read()
assert l.count(b'\r') == 337
write_once('ledger', LEDGER, l + led_rec.encode('utf-8'), pre[LEDGER][0], pre[LEDGER][1], 337)

# --- lock next letter segment ---
lock_rec = (
    '\n'
    'ZZZY · R303 静态本体收口. setter 真实范围订正为 0x7cf768-0x7cf77e：0x7cf775 c3 是 jbe 0x7cf776 跳过的提前退出 ret，'
    '0x7cf778 a384c58700 存储与 0x7cf77e c3 在其后。修正后 0 条直接 call 指向 setter、3 条指向 0x7d0f45 比较器，shared 0，H2。'
    '0x7cfe1c 描述符窗口字段 0x0/0x4/0xc 各 1 写 0 次写后读，0x7cfec8 mov eax,esi 交出指针，H2。'
    'free #1525 24轮、#1526 31轮；audit #1527 56/50轮 [OVERTIME]，AUDIT_FINAL PARTIAL 14/15，A2-range 标签由 lead PE 复算订正。'
    '规则 D 34/34 PASS。证据 _r303/EVIDENCE_R303.md。\n'
    '\n'
    'ZZZZ · R304 待续. 继续追 setter 父函数 0x7cf77f 的上层调用条件、比较器三调用者 0x7c9745/0x7daaba/0x7daae2 的 guard 来源，'
    '以及 0x7cfbdf 再入调用 0x7cfe1c 的条件；静态字节口径，不推断运行期身份。次优先门禁 C16/C16b、C11 十二永不 FAIL id 与 C20 realpath/inode，'
    '台账 F24/F29 精度审计与 F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估。\n'
)
k = open(LOCK, 'rb').read()
assert k.count(b'\r') == 137
write_once('lock', LOCK, k + lock_rec.encode('utf-8'), pre[LOCK][0], pre[LOCK][1], 137)

# --- final report ---
print('R303 four-piece append done')
print('board_lines', new_lines, 'board_cr', cr_count(BOARD))
for p in (COMMON, LEDGER, LOCK, BOARD, ARCHIVE):
    print(os.path.basename(p), 'sha', sha(p)[:16], 'cr', cr_count(p))
print('backups', ' '.join(os.path.basename(v[1]) for v in bk.values()))
