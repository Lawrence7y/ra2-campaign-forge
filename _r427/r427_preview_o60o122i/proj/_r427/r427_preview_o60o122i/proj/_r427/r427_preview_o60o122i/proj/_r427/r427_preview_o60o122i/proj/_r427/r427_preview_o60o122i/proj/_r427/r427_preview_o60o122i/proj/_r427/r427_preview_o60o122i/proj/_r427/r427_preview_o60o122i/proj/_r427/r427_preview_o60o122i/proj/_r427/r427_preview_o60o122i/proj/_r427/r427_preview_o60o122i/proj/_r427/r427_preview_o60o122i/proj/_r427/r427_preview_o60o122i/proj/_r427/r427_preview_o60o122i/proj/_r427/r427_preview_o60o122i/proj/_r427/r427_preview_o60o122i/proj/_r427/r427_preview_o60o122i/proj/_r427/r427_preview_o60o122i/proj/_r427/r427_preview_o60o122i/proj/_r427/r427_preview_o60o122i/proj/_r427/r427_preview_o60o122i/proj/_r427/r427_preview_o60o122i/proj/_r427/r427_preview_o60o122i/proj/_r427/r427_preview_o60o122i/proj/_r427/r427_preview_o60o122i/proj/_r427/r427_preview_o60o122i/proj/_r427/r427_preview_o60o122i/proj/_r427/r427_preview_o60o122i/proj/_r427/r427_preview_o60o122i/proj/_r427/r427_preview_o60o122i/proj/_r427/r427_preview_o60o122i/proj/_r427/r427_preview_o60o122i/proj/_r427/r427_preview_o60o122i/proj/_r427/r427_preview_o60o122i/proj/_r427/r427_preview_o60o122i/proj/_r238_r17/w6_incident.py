"""R238 step 6: record the GOAL write incident + repair honestly in all four files.
No meta-investigation of the writer; only what was observed and what was verified."""
import hashlib, os, re, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
T14 = """**落盘事故与修复（如实记录）.** 本轮 `w2_append` 对 GOAL 的写入当场回读通过（5810420 B / CR 337），但在随后 `w4_gatenote` 的备份读取时发现盘上 GOAL 只剩 **5770930 B / 787 节，末端 §1327**（前缀与 pre-append 备份逐字节相同 ⇒ 是「尾部丢失」而非「内容改写」），截断原因 **未查明、未追查**（避免元审计跑偏）。修复方式：以 `GOAL_THREE_TARGETS_20261018.md.before_r238_append_20261130_054610.bak`（5807680 B / 793 节 / 末端 §1334）为基线，重新拼接 `goal_sec.md` 与门禁注记，写入后断言 **794 节 / 末端 §1335 / CR 337 / 前缀与备份逐字节相同**，实测 5810459 B、sha `ff76101d00c2`。同批次的 R14_COMMON（2555858 B / 272 节 / CR 1081）、LEAD_LOCK（1933694 B / CR 137）、STATUS_BOARD（81805 B / CR 0）三份经同法核对**未受影响**。教训：多文件分批写入时，「上一批的回读通过」不能替代「本批写入前的现场核对」，故本轮把 GOAL 的节数与末节号列入写入后的联合断言。

"""
TGOAL = """**落盘事故与修复.** 本节写入后一度在盘上出现尾部丢失（787 节 / 末端 §1327 / 5770930 B，前缀与 pre-append 备份逐字节相同），已由 pre-append 备份 + 本节正文重建，重建后断言 794 节 / 末端 §1335 / CR 337 / 5810459 B（sha ff76101d00c2）通过；截断原因未查明亦未追查，同批三份文件核对未受影响。

"""
TLOCK = """**落盘事故与修复.** GOAL 在写入后一度出现尾部丢失（787 节 / 末端 §1327），已按 pre-append 备份 + 两段正文重建为 794 节 / 末端 §1335 / CR 337 / 5810459 B 并断言通过；截断原因未查明、未追查；R14_COMMON / LEAD_LOCK / STATUS_BOARD 三份同法核对未受影响。

"""
TBOARD = """**落盘事故与修复.** GOAL 写入后一度尾部丢失（787 节 / 末端 §1327），已按 pre-append 备份 + 两段正文重建（794 节 / 末端 §1335 / CR 337 / 5810459 B，断言通过）；截断原因未查明、未追查；其余三份核对未受影响。

"""
PLAN = [
    (BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081, T14),
    (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 337, TGOAL),
    (BASE + '/lead/LEAD_LOCK', 137, TLOCK),
    (BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0, TBOARD),
]
for path, cr, txt in PLAN:
    old = open(path, 'rb').read()
    assert old.count(b'\r') == cr
    new = old + txt.encode()
    assert new.count(b'\r') == cr
    if path.endswith('STATUS_BOARD.md'):
        assert new.count(b'\n') <= 300
    if path.endswith('GOAL_THREE_TARGETS_20261018.md'):
        ids = [int(m.group(1)) for m in re.finditer(rb'^##\s+\xc2\xa7(\d+)', new, re.M)]
        assert ids[-1] == 1335 and len(ids) == 794, (ids[-1], len(ids))
    dst = '%s/%s.before_r238_incident_%s.bak' % (BKD, os.path.basename(path), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert sha(open(path, 'rb').read()) == sha(old)
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new, 'read-back ' + path
    print('OK %-24s bytes=%d CR=%d lines=%d' % (os.path.basename(path), len(back), back.count(b'\r'), back.count(b'\n')))
