#!/usr/bin/env python3
# R334 four-piece append with exclusive backup, old sha and CR assertion, one-shot write and readback.
import hashlib
import os
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/R17_LEAD_BASELINE'
targets = [
 (ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081,
  '\n## 2.621\n\nR334 static closure. Q1 H2: the 0x87cba8 size-class table is numeric plus CRT heap error strings; the 0x1c entry second column at 0x7f99cc decodes to the R6028 unable to initialize heap message, and no caller of 0x7d1386 consumes the EAX return of 0x7cd93c. Q2 H3: the two writer owner bodies have no named allocator or config call; 0x7cf77f is a global-state-consuming API wrapper but its 0x7e1278 slot raw32 is 0x00410c70, so no static name is established. Lead rule D 46/46 positive and auditor-claim 17/17, with honest negative control correction and two lead expectation corrections. Tasks 2087, 2088 and 2089 used 24, 9 and 16 turns, all 80 requested with no OVERTIME.\n'),
 (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337,
  '\n## §1668\n\nR334 static evidence appended: _r334/EVIDENCE_R334.md records the size-class table string-pointer decoding for Q1 H2 and the writer-body provenance with 0x7cf77f wrapper strengthening for Q2 H3. No gate or FACT_INDEX edit.\n'),
 (ROOT + '/lead/LEAD_LOCK', 137,
  '\n## YA · R17 第 334 轮（2026-12-05）· 尺寸类表字符串与写者来源收口\n'
  '- 问题一：0x87cba8 尺寸类表与 0x7cd93c 分配链是否建立具名 0x1c 记录类型，且 0x7d1386 调用者是否消费 0x7cd93c 的 EAX 返回值。裁定 H2：表为 18 项 stride-8 数值加 CRT 错误字符串，index 12 位于 0x87cc08，字节 1c000000cc997f00，指针 0x7f99cc 解码为 R6028 unable to initialize heap；symbols.json 对分配链地址零命中；唯一调用点 0x7cd87a 前 pop ecx 是清参，EAX 返回值未进入 ECX 或参数。\n'
  '- 问题二：0x7cf778 与 0x7cf6ca 两处全局写者是否有具名分配器或配置路径。裁定 H3：两严格体分别 0x7cf776..0x7cf77e 4 行与 0x7cf6b1..0x7cf6e8 17 行，后者含三条调用但符号表零命中；0x7cf77f 是读取 0xb78b9c 并传给 0x7e1278 的全局状态消费包装，槽 raw32 0x00410c70 仍未静态具名。\n'
  '- 调度说明：免费 HY4 执行卡 2087 用 24 轮、2088 用 9 轮，审计卡 2089 用 16 轮，均申请 80 轮且无 OVERTIME。主会话独立复算 46/46 正控、审计主张复算 17/17；执行卡 A 的 0x87cb00 负控诚实 FAIL 已复算，主会话三处脚本口径错误按实测订正。证据 _r334/EVIDENCE_R334.md。\n'),
 (ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0,
  '\n## R334（2026-12-05）静态收口\n'
  '- 主攻：Q1 H2，0x1c 尺寸类项是 R6028 堆错误字符串而非具名记录；唯一 0x7d1386 调用点不消费分配器 EAX 返回值。Q2 H3，两个全局写者所在严格体无具名分配器或配置调用，0x7cf77f 的全局状态消费包装仍未具名。\n'
  '- 调度：任务 2087、2088、2089 分别用 24、9、16 轮，均申请 80 轮，无 OVERTIME；主会话规则 D 46/46，审计主张复算 17/17；2089 曾两次 OOM 后限内存重跑成功。\n'
  '- 产物：_r334/EVIDENCE_R334.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。\n')
]

os.makedirs(BASE, exist_ok=True)
for path, exp_cr, addition in targets:
    data = open(path, 'rb').read()
    cr = data.count(b'\r')
    if cr != exp_cr:
        print('ABORT unexpected CR', path, cr, exp_cr)
        sys.exit(1)
    old = hashlib.sha256(data).hexdigest()
    tag = os.path.basename(path) + '.R334'
    bak = os.path.join(BASE, tag)
    n = 0
    while True:
        cand = bak if n == 0 else bak + '.' + str(n)
        try:
            fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            os.write(fd, data)
            os.close(fd)
            break
        except FileExistsError:
            n += 1
    assert hashlib.sha256(open(cand, 'rb').read()).hexdigest() == old
    new = data + addition.encode('utf-8')
    tmp = path + '.r334tmp'
    with open(tmp, 'wb') as fh:
        fh.write(new)
    os.replace(tmp, path)
    out = open(path, 'rb').read()
    assert out == new
    ncr = out.count(b'\r')
    if ncr != exp_cr:
        print('ABORT post CR', path, ncr, exp_cr)
        sys.exit(1)
    print('APPEND_OK', path, 'old_sha', old, 'new_bytes', len(out), 'cr', ncr, 'backup', cand)

board = open(ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 'rb').read()
nlines = board.count(b'\n') + (0 if board.endswith(b'\n') else 1)
print('BOARD_LINES', nlines)
if nlines > 300:
    print('ABORT board over 300')
    sys.exit(1)
