#!/usr/bin/env python3
"""R293AH four-piece append + board archive with wx backups and readback verification."""
import os, hashlib, uuid, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
D = os.path.join(ROOT, 'lead/next_re_20261117_r14')
BASE = os.path.join(ROOT, 'R17_LEAD_BASELINE')
ts = time.strftime('%Y%m%dT%H%M%S')
suffix = uuid.uuid4().hex[:8]

paths = {
    'R14': os.path.join(D, 'R14_COMMON.md'),
    'LED': os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'),
    'LOCK': os.path.join(ROOT, 'lead/LEAD_LOCK'),
    'BOARD': os.path.join(D, 'STATUS_BOARD.md'),
    'ARCHIVE': os.path.join(D, 'BOARD_ARCHIVE.md'),
}
expected_cr = {'R14': 1081, 'LED': 337, 'LOCK': 137, 'BOARD': 0, 'ARCHIVE': 2952}
expected_sha = {
    'R14': '632237dcec4bd3bf2ca1843d32ec81768e735a48c0d8ae7023b17cbd108f4e82',
    'LED': 'fd0a1459b724ccc08db716c40cdec8082940228b69d8a389d4897909de7ee191',
    'LOCK': '705da8761fe1d49bdb7dbba5a3c4dad68c5b28c9f750fefd80dbf85c42befc4e',
    'BOARD': 'c38686e3ae39a040ec0285bb078f9accad42d15b0796864bb0d32f1fab562cc7',
    'ARCHIVE': None,
}

r14_add = (
    '\n## 2.408\n\n'
    'R293AH 静态本体：0x87f7e8 写入的 0x7e1964 虚表 16 项全部落 .text，raw 64 字节与 TSV/raw 首指令双路闭合；'
    'imm32 64197e00 共 4 处，其中 0x40d1b2 写全局 0x87f7e8，另 3 处 0x40d295/0x5bda4a/0x5be0ad 均以 this 首字段写同表并同写 0x7e195c，'
    '证明 0x7e1964 是可复用类 vptr。E8 到 16 目标共 163（0x4f42f0=113、0x4f4480=26、0x4f4410=10、0x4f4450=7、0x4f4320=4、0x5bdf50=2、0x5bdf30=1），E9=0；'
    '6 处 ff51 小 disp 候选的最近 ecx 写者全为 mov ecx,[reg]，严格命中 0。0x42d204 call [edx+0x84] 的 0x583180 出参写静态不可闭合，'
    '0x84 超出 16 项虚表 disp 0..0x3c，不能直接等同 vptr。free 卡 1264/1265 申请80实跑10/14轮（1264 OVERTIME），主会话 116 PASS/0 FAIL。'
    '证据 _r293/r293ah/EVIDENCE_R293AH.md。\n'
)
led_add = (
    '\n## §1461\n\n'
    'R293AH 静态本体收口：0x7e1964 16 项虚表落点+字节+4 处构造写固化；三处非全局构造写证明该类 vptr 可复用，'
    '0x87f7e8 只是一个实例；ff51 小 disp 6 候选最近 ecx 写者全为 mov ecx,[reg]，未发现 this=0x87f7e8 的 vptr 分派。'
    '0x583180 出参与 0x42d204 [edx+0x84] 静态不可闭合；0x84 非已证实字段名。'
    'free 1264/1265 实跑 10/14 轮（1264 OVERTIME），lead 116 PASS/0 FAIL。证据 _r293/r293ah/EVIDENCE_R293AH.md。\n'
)
lock_add = (
    '\n**ABB · R293AH 收口.** 静态本体：0x87f7e8 写入的 0x7e1964 16 项虚表全落 .text，raw 64 字节与 TSV 双路闭合；'
    'imm32 64197e00 共 4 处，0x40d1b2 写全局 0x87f7e8，0x40d295/0x5bda4a/0x5be0ad 写各自 this 首字段并同写 0x7e195c，'
    '0x7e1964 是复用类 vptr。E8 到目标共 163、E9 0；6 处 ff51 候选最近 ecx 写者全为 mov ecx,[reg]，严格 vptr 分派 0。'
    '0x42d204 的 0x84 槽静态不可闭合且超出 16 项表范围。free 卡 1264（10轮 OVERTIME）/1265（14轮），主会话 116 PASS/0 FAIL。'
    '未取得：运行期对象类型、虚调用目标、字段名须 win-main；F23/F35/F24/F29 禁止预估。证据 _r293/r293ah/EVIDENCE_R293AH.md。\n\n'
    'ABB short: R293AH proves 0x7e1964 is a reusable class vptr written by three constructors and one global instance 0x87f7e8; '
    'no strict ecx=vptr dispatch found and 0x42d204 [edx+0x84] cannot be statically closed. Evidence _r293/r293ah/EVIDENCE_R293AH.md.\n'
)
board_add = (
    '## R293AH · 静态本体：0x7e1964 虚表 16 项闭合 + 0x42d204 的 0x84 不可直接归因\n\n'
    '- 主攻：0x7e1964 16 项目标全落 .text，raw/TSV 双路闭合；imm32 64197e00 共 4 处，0x40d1b2 写全局 0x87f7e8，另 3 处为构造写 this 首字段并同写 0x7e195c，证明可复用类 vptr。'
    'E8 到目标共 163、E9 0；6 处 ff51 候选最近 ecx 写者全为 mov ecx,[reg]，严格 vptr 分派 0。0x583180 出参写静态不可闭合；0x84 超出 16 项表 disp 0..0x3c。\n'
    '- 子代理：free 1264/1265 申请80实跑10/14轮（1264 OVERTIME 8.37\' vs 8.0\'）；审计 1266 申请50轮本轮预算内未交付，结论一律以主会话复算为准。'
    '主会话 lead_recalc 116 PASS/0 FAIL，订正 E8 rel32 小端回算误报全 0 为实测 163。\n'
    '- 写入：四件套 2.408/§1461/ABB/R293AH，看板归档最早两段；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0/2952。证据 _r293/r293ah/EVIDENCE_R293AH.md。\n\n'
)

def sha(b):
    return hashlib.sha256(b).hexdigest()

orig = {}
for key, path in paths.items():
    data = open(path, 'rb').read()
    if expected_sha[key] is not None:
        assert sha(data) == expected_sha[key], (key, 'sha mismatch')
    assert data.count(b'\r') == expected_cr[key], (key, 'CR mismatch')
    bp = os.path.join(BASE, '%s_R293AH_%s_%s.bak' % (ts, key, suffix))
    fd = os.open(bp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    orig[key] = data

# archive first two board sections (before '## R297'), then append new sections to board
board = orig['BOARD']
marker = b'## R297'
idx = board.index(marker)
arch_add = board[:idx]
board_keep = board[idx:]
new_board = board_keep.rstrip(b'\n') + b'\n\n' + board_add.encode('utf-8')

out = {
    'R14': orig['R14'] + r14_add.encode('utf-8'),
    'LED': orig['LED'] + led_add.encode('utf-8'),
    'LOCK': orig['LOCK'] + lock_add.encode('utf-8'),
    'BOARD': new_board,
    'ARCHIVE': orig['ARCHIVE'].rstrip(b'\n') + b'\n\n' + arch_add.rstrip(b'\n') + b'\n',
}
for key, data in out.items():
    with open(paths[key], 'wb') as f:
        f.write(data)
    rb = open(paths[key], 'rb').read()
    assert rb == data, (key, 'readback mismatch')
    assert rb.count(b'\r') == expected_cr[key], (key, 'CR changed', rb.count(b'\r'))
    print(key, 'bytes', len(rb), 'sha', sha(rb)[:16], 'cr', rb.count(b'\r'), 'lf', rb.count(b'\n'))
assert out['BOARD'].count(b'\n') <= 300, out['BOARD'].count(b'\n')
print('ALL_OK board_lines', out['BOARD'].count(b'\n'))
