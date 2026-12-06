#!/usr/bin/env python3
"""R431 finalize: build four-piece contents, repin C16, preview gate, stage disciplined write.
All bytes measured in-script; no numbers guessed."""
import os, hashlib, re, json, subprocess
from pathlib import Path
BASE = Path('/home/t628/projects/ra2-campaign-forge')
D = BASE/'lead/next_re_20261117_r14'
O = BASE/'_r431/lead'
BAK = BASE/'R17_LEAD_BASELINE'
TARGETS = {
 'R14': (D/'R14_COMMON.md', 1081),
 'LED': (BASE/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'LOCK': (BASE/'lead/LEAD_LOCK', 137),
 'BOARD': (D/'STATUS_BOARD.md', 0),
 'ARCHIVE': (D/'BOARD_ARCHIVE.md', 2952),
 'GATE': (D/'check_disc.py', 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
old = {k: p.read_bytes() for k, (p, _) in TARGETS.items()}
v = json.load(open(O/'verify_cards.json'))
assert v['passed'] == 40 and v['total'] == 40, 'rule-D verification failed'

# --- section-size algorithm identical to gate C16 ---
def sections(text_bytes):
    t = text_bytes.decode('utf-8'); out=[]; cur=None; buf=[]
    for line in t.split('\n'):
        m = re.match(r'^##\s+2\.(\d+)\b', line)
        if m:
            if cur is not None: out.append((cur, len('\n'.join(buf).encode('utf-8'))))
            cur=int(m.group(1)); buf=[line]
        elif cur is not None: buf.append(line)
    if cur is not None: out.append((cur, len('\n'.join(buf).encode('utf-8'))))
    return out
secs = sections(old['R14'])
assert secs[-1][0] == 717, secs[-1]
s717_old = dict(secs)[717]
assert s717_old == 2427, s717_old
S718 = """## 2.718（2026-12-06 R431）0x431b80 调用族定型、0x7c8e17 thunk 分配链与调度口径差异
- 静态主攻：任务2423（Card A，HY4-free 旧口径请80/实派60轮/实际24轮，2.80min 无OVERTIME）逐 VA 复核四个 0x7e3a2c 写点上游定义点 0x431a32/0x431b20/0x431b82/0x432612 与写站点 raw hex；用例内描述 0x431b20 后 call 0x47ae10 被证伪：0x431b20 起 24B 内无 call，首个 call 在 0x431b99→0x7c8b3d；0x47ae10 全段 E8 直调 7 处，0x431b80=251、0x431b7f=0。H3=4 弱判定保留，未跨函数强闭。
- 静态主攻：任务2424（Card B，HY4-free 旧口径请80/实派60轮/实际14轮，2.80min 无OVERTIME）251 个 0x431b80 直调点前 0x40 内 ecx 最后定义分类：LEA_STACK 229（91.2%）、NONE 18（7.2%）、MOV_REG 4（1.6%）、全局/imm 0；push 数 0 占 246（98.0%）。同一 0x7e1668 栈对象构造族获强支持，H2 不成立，H3 部分保留 7.2%；不升格调用约定。
- 静态主攻：任务2425（Card C，HY4-free 旧口径请80/实派60轮/实际21轮，4.17min 无OVERTIME）0x7c8e17 入口 8 字节 6a01ff742408e8200600 为 push-1 thunk，call 0x7c9442；真实分配路径在 0x7c9442：cmp [esp+4],-0x20、call 0x7cfb13、对齐与导入堆调用。三处 0x89e410 写站点 push 8→call→eax→esi→[0x89e410]；2832 个 0x7c8e17 直调点中 176 处前 6 指令含 push 8，6 处 eax 紧接写 esi/内存；0x47ad79 新节点入表与 0x47aded 下一节点出表构成同一全局槽改写模式。H1 强支持，符号/运行期未升格。
- 主会话 _r431/lead/verify_cards.py 40/40 PASS：独立复算 sha、E8 计数、四站点字节、251 调用者集合与 ecx 分类、thunk 字节、allocator 判据、push8 176、全局槽三写站点与 edi 链，正反控（错锚 0x431b79/0x47ac99、虚构 E8 目标）通过。首次运行暴露主会话脚本自身四处口径偏差（expect 8bce 应为 8bf1、capstone.x86.CS_AC_WRITE 常量错误、thunk 截取 8 字节应为 10 hex、push8 窗口应为 0x30 取末 6 指令），已修正后全 PASS；不是子代理证据错误。
- 调度差异：R431 三卡按旧口径派发，卡面写申请80轮但 re-tool 未传 --max-turns，实际 max_turns=60；实际轮次 24/14/21 均未触及上限。用户裁定 R432 起免费执行卡必须显式传 --max-turns 80。
- 写入纪律：看板 246 行未达归档线，无归档；四件套 wx 备份加 sha/CR 断言一次性写入；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
"""
newR14 = old['R14'] + S718.encode('utf-8')
secs2 = sections(newR14)
s717_new = dict(secs2)[717]; s718 = dict(secs2)[718]
assert s717_new == s717_old - 1, (s717_new, s717_old)
print('SECTION 717', s717_old, '->', s717_new, '718', s718, 'bytes')

# --- gate C16 repin ---
src = old['GATE'].decode('utf-8')
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', src, re.S)
assert m
fl = dict((int(a), int(b)) for a, b in re.findall(r'(\d+):\s*(\d+)', m.group(1)))
assert fl[717] == 2427 and 718 not in fl
oldsha = '66c9fbefc4c2a5b2991aff02575a69b5d5aba9477e53f4105daac5ab56180be1'
assert sha('\n'.join('%d:%d' % (k, fl[k]) for k in sorted(fl)).encode()) == oldsha
fl[717] = s717_new; fl[718] = s718
newsha = sha('\n'.join('%d:%d' % (k, fl[k]) for k in sorted(fl)).encode())
block = m.group(1)
block2 = re.sub(r'(?m)^(\s*)717:\s*2427,', lambda mm: mm.group(1)+'717: %d,' % s717_new, block)
assert '717: %d,' % s717_new in block2 and '717: 2427,' not in block2
block2 = block2.rstrip() + '\n    718: %d,\n' % s718
src2 = src[:m.start(1)] + block2 + src[m.end(1):]
assert src2.count(oldsha) == 1
src2 = src2.replace(oldsha, newsha)
newGATE = src2.encode('utf-8')

LED_ADD = "\n## §1765（2026-12-06 R431）0x431b80 调用族与 0x7c8e17 分配链静态定型\n- 任务2423/2424/2425 三张 HY4-free 卡实测：四个 0x7e3a2c 写站点上游 H3 弱保留；251 个 0x431b80 直调点 ecx 定义 LEA_STACK 229/NONE 18/MOV_REG 4，同一栈对象构造族强支持；0x7c8e17 为 push-1 thunk，真实分配在 0x7c9442，三处 [0x89e410]=esi 为 push 8 分配入表，0x47aded 为同一链表出表。主会话 40/40 复算 PASS。\n- 调度差异：R431 三卡旧口径实派 max_turns=60（非80）；R432 起免费执行卡必须显式 --max-turns 80，优先 C16 与 FACT_INDEX 两张独立只读治理卡。\n"
LOCK_ADD = "## ABT · R17 第 431 轮（2026-12-06）· 0x431b80 栈对象族、分配 thunk 与 max_turns 口径差异\n- 任务2423（Card A，HY4-free 旧口径请80/实派60轮/实际24轮，2.80min 无OVERTIME）：四个 mov dst,ecx 定义点与四写站点 raw hex 复核；0x431b20 起 24B 无 call，首个 call 0x431b99→0x7c8b3d，卡面 0x47ae10 前提证伪；H3=4 弱判定。\n- 任务2424（Card B，HY4-free 旧口径请80/实派60轮/实际14轮，2.80min 无OVERTIME）：251 个 0x431b80 E8 直调点 ecx 定义 LEA_STACK=229/NONE=18/MOV_REG=4，全局/imm=0，同一 this 族 H1 强支持，push0=246(98.0%%)。\n- 任务2425（Card C，HY4-free 旧口径请80/实派60轮/实际21轮，4.17min 无OVERTIME）：0x7c8e17 为 push-1 thunk 到 0x7c9442，真实分配器含 size 比较/0x7cfb13/对齐/导入堆；2832 调用点中 push8=176，三处 [0x89e410]=esi 入表，0x47aded 出表；H1 强支持，符号/运行期未升格。\n- 主会话 _r431/lead/verify_cards.py 40/40 PASS（含首次脚本偏差修正）；C16 floor717=%d/floor718=%d 重钉 sha %s；看板 246 行未达归档线；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。\n" % (s717_new, s718, newsha[:16])
BOARD_ADD = """
## R431（2026-12-06）0x431b80 栈对象族、分配 thunk 与 max_turns 口径差异
- 任务2423(Card A HY4-free 旧口径请80/实派60轮/实际24轮，2.80min 无OVERTIME)：四写站点 ecx 来源 H3=4 弱保留；0x431b20 后 24B 无 call，0x47ae10 前提证伪。
- 任务2424(Card B HY4-free 旧口径请80/实派60轮/实际14轮，2.80min 无OVERTIME)：251 个 0x431b80 直调点 ecx 定义 LEA_STACK=229/NONE=18/MOV_REG=4，栈对象构造族 H1 强支持。
- 任务2425(Card C HY4-free 旧口径请80/实派60轮/实际21轮，4.17min 无OVERTIME)：0x7c8e17 push-1 thunk→0x7c9442 分配器；三处 [0x89e410]=esi 入表，0x47aded 出表，H1 强支持。
- 主会话 40/40 复算 PASS；C16 floor717=%d/floor718=%d 重钉 sha；看板 246 行未达归档线；max_turns=60 差异如实记录，R432 起显式 80；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
""" % (s717_new, s718)
newBOARD = old['BOARD'] + BOARD_ADD.lstrip('\n').encode('utf-8')
assert newBOARD.count(b'\n') <= 300
new = {'R14': newR14, 'LED': old['LED'] + LED_ADD.encode(), 'LOCK': old['LOCK'] + LOCK_ADD.encode(),
       'BOARD': newBOARD, 'ARCHIVE': old['ARCHIVE'], 'GATE': newGATE}
for k, (_, cr) in TARGETS.items():
    assert new[k].count(b'\r') == cr, (k, 'CR', new[k].count(b'\r'), cr)
# gate C16 preview
mg = re.search(r'C16_FLOORS = \{(.*?)\n\}', newGATE.decode('utf-8'), re.S)
fl2 = dict((int(a), int(b)) for a, b in re.findall(r'(\d+):\s*(\d+)', mg.group(1)))
assert fl2[717] == s717_new and fl2[718] == s718
assert sha('\n'.join('%d:%d' % (k, fl2[k]) for k in sorted(fl2)).encode()) == newsha
print('C16 preview OK sha', newsha[:16], 'entries', len(fl2))
print('BOARD lines', newBOARD.count(b'\n'))
for k in new: (O/('final_'+k+'.bin')).write_bytes(new[k])
json.dump({'old_sha': {k: sha(v) for k, v in old.items()}, 'final_sha': {k: sha(v) for k, v in new.items()},
           's717_new': s717_new, 's718': s718, 'c16sha': newsha}, open(O/'finalize.json','w'), indent=1)
print('FINALIZE STAGED')
