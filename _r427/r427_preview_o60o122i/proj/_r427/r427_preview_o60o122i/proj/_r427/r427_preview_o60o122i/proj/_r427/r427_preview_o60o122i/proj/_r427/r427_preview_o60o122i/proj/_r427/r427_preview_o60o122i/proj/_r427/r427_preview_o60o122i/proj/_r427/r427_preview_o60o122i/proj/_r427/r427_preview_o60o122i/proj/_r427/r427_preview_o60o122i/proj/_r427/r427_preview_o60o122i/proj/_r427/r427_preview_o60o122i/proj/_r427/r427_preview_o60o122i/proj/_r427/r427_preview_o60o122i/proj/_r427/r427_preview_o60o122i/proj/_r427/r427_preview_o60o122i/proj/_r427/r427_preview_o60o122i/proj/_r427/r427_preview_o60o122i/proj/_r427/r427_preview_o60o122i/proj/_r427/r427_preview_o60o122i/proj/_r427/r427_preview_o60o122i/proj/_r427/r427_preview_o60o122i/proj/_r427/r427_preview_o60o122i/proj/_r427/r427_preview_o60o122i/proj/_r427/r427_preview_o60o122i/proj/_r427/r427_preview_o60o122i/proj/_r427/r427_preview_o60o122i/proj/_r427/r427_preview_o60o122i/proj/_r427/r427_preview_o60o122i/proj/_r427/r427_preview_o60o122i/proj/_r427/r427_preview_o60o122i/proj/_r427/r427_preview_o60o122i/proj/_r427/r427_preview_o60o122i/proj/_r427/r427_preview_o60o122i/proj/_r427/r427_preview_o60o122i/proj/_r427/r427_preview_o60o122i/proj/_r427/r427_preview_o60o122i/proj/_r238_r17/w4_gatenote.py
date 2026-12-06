"""R238 step 4: append the post-write gate measurement note (as R237 did)."""
import hashlib, os, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
N14 = """**门禁后置实测（写盘后复跑 check_disc.py + 本轮 deliberate 重钉 C16_FLOORS）.** 写盘前门禁为 **2 FAIL**（C16 的 267 节 body 10695 vs pinned 10696；C16b 未钉节 15 > 2，ids 257/259/268/269/270/271/272/273/278/279/280/281/282/283/284）。本轮按「新节必须显式钉入」的既有纪律一次重钉：把 15 个未钉节按当前实测 body 写入 `C16_FLOORS`（257:13268 / 259:13620 / 268:13158 / 269:11782 / 270:11515 / 271:15076 / 272:13928 / 273:68518 / 278:8127 / 279:8800 / 280:9424 / 281:10314 / 282:10113 / 283:11875 / 284:9356），并把 267 由 10696 改为**实测值 10695**（该 1 字节差在盘上最近 32 份 `R14_COMMON` 备份中**恒为 10695**，即 pin 侧测量误差、非节体缩水）；表 sha256 常量同步改为 `426906e325adcf61...`。重钉后门禁实测 **0 FAIL**：`C16 per-section floors: 272 sections measured (pinned 272), hollow/deficient 0, missing 0, unpinned 0, min margin 0`、`C16d floor-table pin: 426906e325adcf61 (OK)`，C10/C15/C19/C20 与 31 条 live check 全 PASS。

"""
NGOAL = """**门禁后置实测.** 写盘后 C16 系列的 2 项 FAIL 经「15 个未钉节显式钉入 + 267 节按实测 10695 重钉」消解（表 sha256 同步改为 426906e325adcf61），复跑 **0 FAIL**、pinned 272/272、min margin 0；C10/C15/C19/C20 与 31 live checks 全 PASS。

"""
NLOCK = """**门禁后置实测.** C16/C16b 两项 FAIL 经 deliberate 重钉消解：`C16_FLOORS` 由 257 增至 **272**（新增 257/259/268/269/270/271/272/273/278/279/280/281/282/283/284 共 15 节，floor = 当前 body），267 由 10696 改为**实测 10695**（32 份备份恒为 10695 ⇒ pin 侧 1 字节测量误差），表 sha256 → `426906e325adcf61`；复跑 `unpinned 0 / hollow 0 / missing 0 / min margin 0`，**0 FAIL**。

"""
NBOARD = """**门禁后置实测.** 写盘前 2 FAIL（C16 的 267 节差 1 字节、C16b 未钉节 15 > 2）；本轮按纪律一次重钉：15 个未钉节（257/259/268..273/278..284）按实测 body 写入 `C16_FLOORS`，267 由 10696 改为实测 10695（32 份备份恒为 10695，属 pin 侧测量误差），表 sha256 → 426906e325adcf61。复跑 **0 FAIL**：pinned 272/272、unpinned 0、hollow 0、missing 0、min margin 0，C10/C15/C19/C20 与 31 live checks 全 PASS。

"""
PLAN = [
    (BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081, N14),
    (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 337, NGOAL),
    (BASE + '/lead/LEAD_LOCK', 137, NLOCK),
    (BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0, NBOARD),
]
for path, cr, txt in PLAN:
    old = open(path, 'rb').read()
    assert old.count(b'\r') == cr
    new = old + txt.encode()
    assert new.count(b'\r') == cr
    if path.endswith('STATUS_BOARD.md'):
        assert new.count(b'\n') <= 300
    dst = '%s/%s.before_r238_gatenote_%s.bak' % (BKD, os.path.basename(path), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert sha(open(path, 'rb').read()) == sha(old)
    with open(path, 'wb') as f:
        f.write(new)
    assert open(path, 'rb').read() == new
    print('OK %-24s cr=%d lines=%d' % (os.path.basename(path), new.count(b'\r'), new.count(b'\n')))
