# -*- coding: utf-8 -*-
"""R230 p3 就地订正：把「add ecx,0xf8 = 请求尺寸 + 0xf8 头」订正为「入参 ecx = arena 块基址，add 跳过 0xf8 B 块头」
依据 m15/m16（0x405b55 mov ecx,[0x87e29c] 全局块 / 0x4078bd mov ecx,[esp+0x10] = this / 0x4073c0 mov eax,[ecx] 读链头）
每个替换断言命中数 == 1，改动前 wx 备份 + 旧 sha 断言，改动后回读校验 CR 与字节。"""
import os, hashlib
BASE = '/home/t628/projects/ra2-campaign-forge/lead'
BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
sha8 = lambda b: hashlib.sha256(b).hexdigest()[:8]

JOBS = {
 'R14': (os.path.join(BASE, 'next_re_20261117_r14/R14_COMMON.md'), 'dc4f91c4', 1081, [
   ('`add ecx,0xf8`（请求尺寸 + 0xf8 头）',
    '`add ecx,0xf8`（跳过 ecx 所指 arena 块的 0xf8 B 块头 ⇒ 空闲链头指针）'),
   ('体内触及 ecx 的只有 `add ecx,0xf8` 一处（此后 ecx 全被覆盖为 `[eax+0xa0]`/`eax`）⇒ ecx 是 this 而非尺寸。',
    '体内触及 ecx 的只有 `add ecx,0xf8` 一处（此后 ecx 全被覆盖为 `[eax+0xa0]`/`eax`）⇒ 入参 ecx 是 arena 块基址而非请求尺寸：`0x407860` 传 `[esp+0x10]`（= this，块在对象尾部 +0xf8），`0x405b68` 传全局 `[0x87e29c]`（`.data`，初值 `0x80000a70`）。'),
   ('② `0x4035f0` 池的宿主类型（`add ecx,0xf8` 头、0x7f 上限、0x666 阈值三项常量语义）；',
    '② `0x4035f0` 的 `0x7f` 上限与 `0x666` 阈值两项常量语义（arena 块基址已定：`this+0xf8` 自托管 或 全局 `[0x87e29c]`，块头恒 0xf8 B）；'),
   ('**九 · 本轮自错 6 条（0 进结论）.**', '**九 · 本轮自错 7 条（0 进结论）.**'),
   ('改「解码后按 op_str 匹配」后全通过。',
    '改「解码后按 op_str 匹配」后全通过；E7 四件套初稿把 `0x4035f0` 的 `add ecx,0xf8` 写成「请求尺寸 + 0xf8 头」，m15/m16 复算定案为「入参 ecx = arena 块基址，`add ecx,0xf8` 跳过 0xf8 B 块头取空闲链头」（两调用点 `0x4078bd` 传 this、`0x405b55` 传全局 `[0x87e29c]`），落盘文本已就地订正。'),
   ('`m14_timer.py` 11 断言 / 0 FAIL。',
    '`m14_timer.py` 11 断言 / 0 FAIL、`m16_arena2.py` 17 断言 / 0 FAIL（`m15_arena.py` 11 条中 1 条属 E7 措辞自错，结论由 m16 订正）。'),
 ]),
 'GOAL': (os.path.join(BASE, 'GOAL_THREE_TARGETS_20261018.md'), '65f250d2', 337, [
   ('`add ecx,0xf8`（头尺寸）', '`add ecx,0xf8`（跳过 arena 块 0xf8 B 块头取空闲链头）'),
   ('② `0x4035f0` 池宿主类型（0xf8 头 / 0x7f 上限 / 0x666 三常量语义）；',
    '② `0x4035f0` 的 0x7f 上限与 0x666 阈值常量语义（arena 块基址已定：this+0xf8 自托管 或 全局 [0x87e29c]，块头 0xf8 B）；'),
   ('- **自错 6 条（0 进结论）**：', '- **自错 7 条（0 进结论）**：'),
   ('`[-6:-4]` 切片致假 FAIL。',
    '`[-6:-4]` 切片致假 FAIL；E7 `add ecx,0xf8` 误写为「请求尺寸 + 头」，实为「arena 块基址 + 跳过 0xf8 B 块头」（两调用点 0x4078bd 传 this、0x405b55 传全局 [0x87e29c]），落盘后经 m15/m16 就地订正。'),
   ('`m14_timer.py` 11 断言 / 0 FAIL。',
    '`m14_timer.py` 11 断言 / 0 FAIL、`m16_arena2.py` 17 断言 / 0 FAIL。'),
 ]),
 'LOCK': (os.path.join(BASE, 'LEAD_LOCK'), '453700ef', 137, [
   ('`add ecx,0xf8`（请求尺寸 + 0xf8 头）', '`add ecx,0xf8`（跳过 arena 块 0xf8 B 块头 ⇒ 空闲链头）'),
   ('体内触及 ecx 的仅 `add ecx,0xf8` 一处，此后 ecx 全被覆盖 ⇒ ecx 是 this 而非尺寸。',
    '体内触及 ecx 的仅 `add ecx,0xf8` 一处，此后 ecx 全被覆盖 ⇒ 入参 ecx 是 arena 块基址而非尺寸（两调用点：`0x4078bd mov ecx,[esp+0x10]` 传 this ⇒ 块在对象尾部 +0xf8；`0x405b55 mov ecx,[0x87e29c]` 传 `.data` 全局块，初值 `0x80000a70`）。'),
   ('② 0x4035f0 池宿主类型（0xf8 头 / 0x7f 上限 / 0x666 阈值三常量语义）；',
    '② 0x4035f0 的 0x7f 上限与 0x666 阈值常量语义（arena 块基址已定，块头 0xf8 B）；'),
 ]),
 'BOARD': (os.path.join(BASE, 'next_re_20261117_r14/STATUS_BOARD.md'), '9fa07ac2', 0, [
   ('`add ecx,0xf8`（+0xf8 头）', '`add ecx,0xf8`（跳过 arena 块 0xf8 B 块头）'),
   ('ecx 只做 `add ecx,0xf8` 后不再作尺寸 ⇒ ecx = this。',
    'ecx 只做 `add ecx,0xf8` 后不再作尺寸 ⇒ 入参 ecx = arena 块基址（0x4078bd 传 this ⇒ 块在对象尾部 +0xf8；0x405b55 传全局 `[0x87e29c]`）。'),
   ('**自错 6 条 0 进结论**：', '**自错 7 条 0 进结论**：'),
   ('`[-6:-4]` 切片致假 FAIL。',
    '`[-6:-4]` 切片致假 FAIL；E7 `0x4035f0` 的 `add ecx,0xf8` 语义误写为「请求尺寸 + 头」，m16 订正为「入参 ecx = arena 块基址（this+0xf8 或全局 0x87e29c），add 跳 0xf8 B 块头」。'),
   ('`m14_timer.py` 11 断言 / 0 FAIL。', '`m14_timer.py` 11 断言 / 0 FAIL、`m16_arena2.py` 17 断言 / 0 FAIL。'),
 ]),
}

for key, (path, oldsha, cr, pairs) in JOBS.items():
    raw = open(path, 'rb').read()
    assert sha8(raw) == oldsha, (key, 'sha 不符', sha8(raw), oldsha)
    assert raw.count(b'\r') == cr, (key, 'CR 不符', raw.count(b'\r'), cr)
    txt = raw.decode('utf-8')
    for old, new in pairs:
        n = txt.count(old)
        assert n == 1, (key, '命中数', n, old[:40])
        txt = txt.replace(old, new)
    newraw = txt.encode('utf-8')
    bp = os.path.join(BAK, os.path.basename(path) + '.before_r230_fix_%s_20261129.bak' % key)
    fd = os.open(bp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
    assert open(bp, 'rb').read() == raw
    with open(path, 'wb') as f:
        f.write(newraw)
    back = open(path, 'rb').read()
    assert back == newraw
    assert back.count(b'\r') == cr, (key, 'CR 改变', back.count(b'\r'))
    print('%s 订正 %d 处  %d -> %d B  CR %d  LF %d  sha %s' % (
        key, len(pairs), len(raw), len(back), back.count(b'\r'), back.count(b'\n'), sha8(back)))
