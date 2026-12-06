# -*- coding: utf-8 -*-
"""R230 p4：仅订正 STATUS_BOARD（上一版 p3 因 R229 段存在同名串「自错 6 条」命中 2 次而中止，BOARD 未改）
用带上下文的唯一锚点，逐条断言命中数 == 1。"""
import os, hashlib
BASE = '/home/t628/projects/ra2-campaign-forge/lead'
BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
path = os.path.join(BASE, 'next_re_20261117_r14/STATUS_BOARD.md')
sha8 = lambda b: hashlib.sha256(b).hexdigest()[:8]
raw = open(path, 'rb').read()
assert sha8(raw) == '9fa07ac2', sha8(raw)
assert raw.count(b'\r') == 0
txt = raw.decode('utf-8')

PAIRS = [
 ('`add ecx,0xf8`（+0xf8 头）',
  '`add ecx,0xf8`（跳过 arena 块 0xf8 B 块头）'),
 ('ecx 只做 `add ecx,0xf8` 后不再作尺寸 ⇒ ecx = this。',
  'ecx 只做 `add ecx,0xf8` 后不再作尺寸 ⇒ 入参 ecx = arena 块基址（0x4078bd 传 this ⇒ 块在对象尾部 +0xf8；0x405b55 传全局 `[0x87e29c]`）。'),
 ('三问 Q1/Q2/Q3 复算一致。\n**自错 6 条 0 进结论**：',
  '三问 Q1/Q2/Q3 复算一致。\n**自错 7 条 0 进结论**：'),
 ('`[-6:-4]` 切片致假 FAIL。\n\n**判据**：',
  '`[-6:-4]` 切片致假 FAIL；E7 `0x4035f0` 的 `add ecx,0xf8` 语义误写为「请求尺寸 + 头」，m16 订正为「入参 ecx = arena 块基址（this+0xf8 或全局 0x87e29c），add 跳 0xf8 B 块头」。\n\n**判据**：'),
 ('`m14_timer.py` 11 断言 / 0 FAIL。INS = 1394186 条',
  '`m14_timer.py` 11 断言 / 0 FAIL、`m16_arena2.py` 17 断言 / 0 FAIL。INS = 1394186 条'),
]
for old, new in PAIRS:
    n = txt.count(old)
    assert n == 1, ('命中数', n, old[:50])
    txt = txt.replace(old, new)
newraw = txt.encode('utf-8')
bp = os.path.join(BAK, 'STATUS_BOARD.md.before_r230_fix2_BOARD_20261129.bak')
fd = os.open(bp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(raw)
assert open(bp, 'rb').read() == raw
with open(path, 'wb') as f:
    f.write(newraw)
back = open(path, 'rb').read()
assert back == newraw and back.count(b'\r') == 0
print('BOARD 订正 %d 处  %d -> %d B  CR %d  LF %d  sha %s' % (
    len(PAIRS), len(raw), len(back), back.count(b'\r'), back.count(b'\n'), sha8(back)))
print('R229 段未被误改：', 'E1 `IDX` 用 `{a:k for k,a in enumerate(INS)}`' in txt)
