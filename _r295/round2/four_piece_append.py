#!/usr/bin/env python3
"""R295 round-two four-piece append with strict write discipline. No backticks in appended text."""
import hashlib
import pathlib
import datetime

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

FILES = [
    ('R14_COMMON.md', ROOT / 'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    ('GOAL', ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('LEAD_LOCK', ROOT / 'lead/LEAD_LOCK', 137),
    ('STATUS_BOARD.md', ROOT / 'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
]

adds = {
    'R14_COMMON.md': (
        '\n## 2.448（R295 第二轮）· 0x7ee350 槽分发与容器入口上层调用\n\n'
        '- Q1 条件性 H2：0x7ee350 槽偏移 0x0..0x5c 共 10998 间接 call、26 间接 jmp，24/24 偏移命中；唯一 0x007ee350 写回点 0x5c1530 为 c70650e37e00 mov [esi],0x7ee350，ModRM mod=00 rm=110 即位移 0x0。偏移量判据下仅 0x0 MATCH（817 处 call），其中 1 处基址 esi 在 0x7ac571，为链表节点析构回调上下文，不建立对象身份绑定；H1 在位移层否证。反控 offset 0xf0 实测 27 命中而非 0，落在槽集合外，不改判定。\n'
        '- Q2 混合结论：0x5d7e50 直接 E8/E9 入边 1（0x6be0eb），0x5d7590 入边 6（0x5d7d5a/5d7d86/5d7db2/5d7dde/5d7e0a/5d7e36）；四全局绝对间接 call/jmp 0 处、伪全局 0xabfdfc 0 处；字面 005d5b20 0 行、LE 字节 205b5d00 17 行全为 push；H2 否证，H1 的零派发子句成立但单 caller 子句仅 1/2 成立。卡 B 的 80 mov-immediate writes 标签订正为内存语法 80 行等于 17 立即写加 43 寄存器写加 20 读，另有 10 行寄存器装载全局地址。\n'
        '- free 执行卡 #1420 23轮209秒、#1421 13轮150秒均无 OVERTIME；deepseek 审计 #1422 32轮403秒无 OVERTIME，10/10 数值复现且 B5 标签缺陷，审计 9/9 自测 PASS；主会话 lead_recalc 9 组全 PASS，并复算 B5 分类。证据 _r295/round2/EVIDENCE_R295_ROUND2.md。门禁/FACT_INDEX 不回填。\n'
    ).encode('utf-8'),
    'GOAL': (
        '\n## §1498（R295 第二轮）· 虚表槽分发判据与回调消费否定\n\n'
        '- Q1：0x7ee350 槽偏移全 24 个均有间接 call/jmp 命中（10998/26），但唯一写回 0x5c1530 目标是 [esi] 位移 0x0；817 个 offset-0 间接 call 中仅 0x7ac571 用 esi，属另一对象上下文，故只成立位移级条件 H2，不绑定对象身份。\n'
        '- Q2：0x5d7e50/0x5d7590 直接入边 1/6 不对称，四全局间接派发到 0x5d5b20 为 0；回调字面以 LE 字节 push 形式出现 17 处，注册语义成立、消费未证。\n'
        '- free #1420 23轮、#1421 13轮，审计 #1422 32轮；主会话 9 组 PASS 并订正 B5 标签。证据 _r295/round2/EVIDENCE_R295_ROUND2.md。门禁/FACT_INDEX 不回填。\n'
    ).encode('utf-8'),
    'LEAD_LOCK': (
        '\nABE · R295 第二轮收口. Q1 条件性 H2：0x7ee350 24 槽偏移均有间接分发（10998 call/26 jmp），写回 0x5c1530 位移 0x0，817 offset-0 calls 中 1 处 esi 基址在 0x7ac571，对象身份未证；offset 0xf0 反控实测 27 命中落在槽外。Q2 混合结论：0x5d7e50/0x5d7590 入边 1/6，四全局间接派发 0，回调 0x5d5b20 的 17 处均 push 注册、无静态消费；80 mov 行订正为 17 立即写加 43 寄存器写加 20 读。free #1420 23轮/#1421 13轮无 OVERTIME，审计 #1422 32轮 10/10 数值复现 B5 标签缺陷，主会话 9 组 PASS。门禁 2 FAIL 现态不回填，V657 保持；运行期身份/容器值/动态落点留 win-main。证据 _r295/round2/EVIDENCE_R295_ROUND2.md。\n'
    ).encode('utf-8'),
    'STATUS_BOARD.md': (
        '## R295-second（2026-12-03）· 静态本体：虚表槽分发与容器回调消费\n'
        '- 开局问题：0x7ee350 槽是否有静态间接分发并与写回绑定？0x5d7e50/0x5d7590 上层调用与 0x5d5b20 是否经四全局派发？判据为槽偏移 call/jmp 计数与写回位移、直接入边与全局间接操作数。\n'
        '- Q1：10998 call/26 jmp 覆盖 24/24 槽偏移；写回 0x5c1530 目标 [esi]+0x0；817 offset-0 calls 中 1 处 esi 在 0x7ac571，对象身份未证；条件性 H2，H1 位移层否证。\n'
        '- Q2：直接入边 1/6 不对称；四全局间接派发 0；005d5b20 字面 0 行、205b5d00 17 行全 push；H2 否证、H1 消费子句成立但单 caller 子句仅 1/2，80 mov 行标签已订正。\n'
        '- 子代理：free #1420 23轮209秒/#1421 13轮150秒无 OVERTIME；deepseek #1422 32轮403秒无 OVERTIME，10/10 复现且 B5 标签缺陷；主会话 lead_recalc 9 组全 PASS。\n'
        '- 四件套：R14 2.448、台账 §1498、LEAD_LOCK ABE、看板 R295-second。证据 _r295/round2/EVIDENCE_R295_ROUND2.md。门禁 exit 1、2 FAIL（C16/C16b）现态不回填；V657 未回退；未启动游戏，无孤儿。\n'
    ).encode('utf-8'),
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

report = []
for key, path, exp_cr in FILES:
    data = path.read_bytes()
    old_sha = sha(data)
    cr = data.count(b'\r')
    assert cr == exp_cr, (key, 'CR', cr, exp_cr)
    if key == 'STATUS_BOARD.md':
        lines = data.count(b'\n') + (0 if data.endswith(b'\n') else 1)
        assert lines < 260, (key, 'lines', lines, 'archive first')
    backup = BASE / ('%s.r295round2_four.%s.bak' % (path.name, STAMP))
    with backup.open('xb') as f:
        f.write(data)
    assert backup.read_bytes() == data
    assert sha(backup.read_bytes()) == old_sha
    new = data + adds[key]
    if key == 'STATUS_BOARD.md':
        assert b'\r' not in adds[key]
    assert b'`' not in adds[key], (key, 'backtick')
    path.write_bytes(new)
    back = path.read_bytes()
    assert sha(back[:len(data)]) == old_sha, (key, 'prefix mutated')
    assert back[len(data):] == adds[key], (key, 'append mismatch')
    assert back.count(b'\r') == exp_cr, (key, 'CR changed', back.count(b'\r'))
    report.append((key, old_sha[:12], sha(back)[:12], cr, back.count(b'\n'), str(backup)))

for r in report:
    print('PASS', *r)
print('FOUR_PIECE_APPEND_OK')
