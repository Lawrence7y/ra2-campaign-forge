#!/usr/bin/env python3
"""R476 atomic four-piece append + board archive + C16 re-pin, with wx backups and sha/CR assertions."""
import os, hashlib, datetime, re, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
D = os.path.join(ROOT, "lead/next_re_20261117_r14")
BAK = os.path.join(ROOT, "R17_LEAD_BASELINE")
STAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
LOG = open(os.path.join(ROOT, "_r476/four_piece_append.log"), "w", encoding="utf-8")
def log(s):
    print(s)
    LOG.write(s + "\n"); LOG.flush()
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b"\r")

def read(path): return open(path, "rb").read()
def wx_backup(path, label):
    src = read(path)
    name = os.path.basename(path) + ".R476_%s.wx.bak" % STAMP
    bp = os.path.join(BAK, name)
    with os.fdopen(os.open(bp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644), "wb") as f: f.write(src)
    return src, bp

def write_assert(path, old, new, expect_cr=None, expect_lf=None):
    assert sha(old) != sha(new), "no change: " + path
    if expect_cr is not None: assert cr(new) == expect_cr, (path, "CR", cr(new))
    if expect_lf is not None: assert new.count(b"\n") == expect_lf, (path, "LF")
    tmp = path + ".tmp_r476"
    with open(tmp, "wb") as f: f.write(new)
    os.replace(tmp, path)
    back = read(path)
    assert back == new, "readback mismatch " + path
    return sha(old), sha(new)

# ---------- 1) ARCHIVE first two board sections (R425, R426: lines 1..11 incl trailing blank) ----------
bp = os.path.join(D, "STATUS_BOARD.md")
archp = os.path.join(D, "BOARD_ARCHIVE.md")
b_old, b_bak = wx_backup(bp, "BOARD")
a_old, a_bak = wx_backup(archp, "ARCHIVE")
assert cr(b_old) == 0 and cr(a_old) == 2952
assert sha(b_old) == hashlib.sha256(b_old).hexdigest()
lines = b_old.decode("utf-8").split("\n")
heads = [i for i,l in enumerate(lines) if l.startswith("## ")]
assert heads[0] == 0 and heads[1] == 6 and heads[2] == 12, heads[:3]
cut = heads[2]  # 12 -> archive lines[0:12] (R425 blank + R426 blank), keep from line 12
archived = "\n".join(lines[:cut]) + "\n"
remaining = "\n".join(lines[cut:])
assert remaining.startswith("## R427")
a_new = a_old + archived.encode("utf-8")
b_new = remaining.encode("utf-8")
log("BOARD archive old_sha=%s backup=%s new_sha=%s CR=%d LF=%d" % (
    sha(b_old), os.path.basename(b_bak), sha(b_new), cr(b_new), b_new.count(b"\n")))
log("ARCHIVE old_sha=%s backup=%s new_sha=%s CR=%d LF=%d" % (
    sha(a_old), os.path.basename(a_bak), sha(a_new), cr(a_new), a_new.count(b"\n")))
assert cr(a_new) == 2952 and cr(b_new) == 0
with open(bp, "wb") as f: f.write(b_new)
with open(archp, "wb") as f: f.write(a_new)
assert read(bp) == b_new and read(archp) == a_new

# ---------- 2) FOUR PIECES ----------
r14 = os.path.join(D, "R14_COMMON.md")
led = os.path.join(ROOT, "lead/GOAL_THREE_TARGETS_20261018.md")
lock = os.path.join(ROOT, "lead/LEAD_LOCK")
specs = [
    (r14,
     "\n## 2.764\n"
     "- R476 静态主攻：KERNEL32!GetLastError 槽 0x7E1200（idx=76/hint=0x11A）裸锚 ff1500127e00 全镜像命中 71 处且逐处解码为真实 IAT call，分布于多函数、EAX 首次消费域不相交，判 H2；KERNEL32!SetLastError 槽 0x7E12B4（idx=121/hint=0x271）裸锚 ff15b4127e00 唯一命中 0x7D1467，静态字节不足以区分 H1/H2，判 H3。主会话规则 D 复算 46/46 PASS（含 71/1 站点、四类反控全 0、HeapFree 正控 4、A/B 两卡 E8 口径 77929/68253 精确复现）。\n",
     1081),
    (led,
     "\n## §1810\n"
     "- R476 台账：GetLastError 0x7E1200 与 SetLastError 0x7E12B4 的 IAT 调用链证据落 _r476/，任务 2570（34 轮/4.5 分）与 2571（21 轮/4.0 分）均 succeeded 无 OVERTIME；主会话复算 46/46 PASS。未改 EXE、FACT_INDEX、判据或运行期语义。\n",
     337),
    (lock,
     "\n## ADM · R17 第 476 轮（2026-12-07）· GetLastError H2 / SetLastError H3 静态闭合与复算 46/46\n"
     "- 任务 2570（HY4-free 执行卡申请 80 轮，权威 34 轮/4.5 分/无 OVERTIME）交付 _r476/cardA_summary.md/cardA_evidence.txt/cardA_forensic.py；任务 2571（权威 21 轮/4.0 分/无 OVERTIME）交付 cardB 三件。\n"
     "- 实测：GetLastError 真实槽 0x7E1200（idx 76/hint 0x11A）裸锚 ff1500127e00 命中 71 处全部为真实 IAT call，分属多函数且 EAX 首次消费域不相交判 H2；SetLastError 槽 0x7E12B4（idx 121/hint 0x271）裸锚 ff15b4127e00 唯一命中 0x7D1467，静态不足判 H3。两卡错锚 +1/+2、末字节 01、deadbeef 反控均 0，HeapFree 正控 4。主会话复算 _r476/main_recompute.txt 46/46 PASS。\n"
     "- 看板 261 行达归档线，先归档最早 R425/R426 两段至 BOARD_ARCHIVE（CR 保持 2952），看板降至 249 行后追加 R476。四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 业务判据（仅限 C16 逐节显式重钉）；未启动 gamemd.exe，无孤儿。\n",
     137),
]
for path, addition, want_cr in specs:
    old, bak = wx_backup(path, "FOUR")
    assert cr(old) == want_cr, (path, cr(old))
    new = old + addition.encode("utf-8")
    o, n = write_assert(path, old, new, expect_cr=want_cr)
    log("%s old_sha=%s backup=%s new_sha=%s CR=%d LF=%d" % (
        os.path.basename(path), o, os.path.basename(bak), n, cr(new), new.count(b"\n")))

# board append (post-archive)
b_pre = read(bp)
assert cr(b_pre) == 0
board_add = ("## R476 · 2026-12-07\n"
    "- 2570/2571 两张 HY4-free 执行卡：GetLastError 槽 0x7E1200 裸锚 71 处全真实 IAT call、多函数/EAX 消费域不相交判 H2；SetLastError 槽 0x7E12B4 唯一命中 0x7D1467 判 H3。主会话复算 46/46 PASS。\n"
    "- 看板先归档最早 R425/R426 两段（261→249 行）后追加本轮；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.764 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。\n")
b_post = b_pre + board_add.encode("utf-8")
write_assert(bp, b_pre, b_post, expect_cr=0)
log("BOARD append new_sha=%s CR=%d LF=%d" % (sha(b_post), cr(b_post), b_post.count(b"\n")))
assert b_post.count(b"\n") <= 300

# ---------- 3) C16 re-pin section 764 floor ----------
cp = os.path.join(D, "check_disc.py")
c_old, c_bak = wx_backup(cp, "C16REPIN")
src = c_old.decode("utf-8")
# measure 2.764 section bytes from the written file
r14b = read(r14).decode("utf-8")
m = re.search(r"^## 2\.764\b.*?(?=^## 2\.|\Z)", r14b, re.M | re.S)
assert m, "2.764 section not found"
sec764 = m.group(0)
floor764 = len(sec764.encode("utf-8"))
assert floor764 > 100
# insert pin and update sha after recomputing normalized table
assert re.search(r"^    763: 300,$", src, re.M)
src2 = re.sub(r"^    763: 300,$", "    763: 300,\n    764: %d," % floor764, src, count=1, flags=re.M)
assert src2 != src
# recompute new C16_FLOORS_SHA256 by executing just the table region
def table_sha(s):
    m2 = re.search(r"C16_FLOORS\s*=\s*\{(.*?)\n\}", s, re.S)
    assert m2
    table = {}
    for line in m2.group(1).splitlines():
        mm = re.match(r"\s*(\d+):\s*(\d+),", line)
        if mm: table[int(mm.group(1))] = int(mm.group(2))
    norm = "\n".join("%d:%d" % (k, table[k]) for k in sorted(table))
    return hashlib.sha256(norm.encode()).hexdigest(), table
new_sha, table = table_sha(src2)
assert table[764] == floor764
old_sha = re.search(r"C16_FLOORS_SHA256\s*=\s*'([0-9a-f]{64})'", src).group(1)
src3 = src2.replace(old_sha, new_sha, 1)
assert src3 != src2 and new_sha != old_sha
# write with backup and CR assertion (file is all-LF)
c_new = src3.encode("utf-8")
o, n = write_assert(cp, c_old, c_new)
log("check_disc.py old_sha=%s backup=%s new_sha=%s floor764=%d old_c16sha=%s new_c16sha=%s" % (
    o, os.path.basename(c_bak), n, floor764, old_sha, new_sha))
LOG.close()
print("DONE")
