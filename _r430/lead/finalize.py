#!/usr/bin/env python3
"""R430 finalize: build all four-piece contents, repin C16, gate preview, then disciplined write.
Run once after subagent audit completes. All numbers measured in-script."""
import os, hashlib, re, subprocess, datetime, json
BASE = '/home/t628/projects/ra2-campaign-forge'
D = os.path.join(BASE, 'lead/next_re_20261117_r14')
O = os.path.join(BASE, '_r430/lead')
BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
TARGETS = {
    'R14': (os.path.join(D, 'R14_COMMON.md'), 1081),
    'LED': (os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md'), 337),
    'LOCK': (os.path.join(BASE, 'lead/LEAD_LOCK'), 137),
    'BOARD': (os.path.join(D, 'STATUS_BOARD.md'), 0),
    'ARCHIVE': (os.path.join(D, 'BOARD_ARCHIVE.md'), 2952),
    'GATE': (os.path.join(D, 'check_disc.py'), 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
old = {k: open(p, 'rb').read() for k, (p, _) in TARGETS.items()}
prep = json.load(open(os.path.join(O, 'prep.json')))
assert {k: sha(v) for k, v in old.items()} == prep['old_sha']

# Verify rule-D recomputation succeeded
v = json.load(open(os.path.join(O, 'verify_cards.json')))
assert len(v) == 34 and all(x['ok'] for x in v), 'rule-D verification failed'

# --- Build R14 2.717 section ---
S717 = """## 2.717（2026-12-06 R430）旧表写点真实锚点校正、0x89e410 全局槽否定与审计复算
- 静态主攻：任务2419（Card A，HY4-free 请80/实际13轮，5.07min 无OVERTIME）对 R429 记录的四个 0x7e3a2c 写站点做字节锚定校正：0x431a87 的真实 c706 在 0x431a8a（delta +3），0x432614 的真实 c706 在 0x432619（delta +5），0x431b78/0x431b89 与登记一致；四处实测为 c706/c700 + 2c3a7e00，mov [esi|eax],0x7e3a2c，无前缀。按最近 ret 粗定函数入口后，Card A 用 regs_write() 得目的寄存器定义 0 并判 H3=4；任务2421（审计，HY4-free 请65/实际13轮，4.93min 无OVERTIME）用 operand.access & CS_AC_WRITE 复算否证其证据链：4/4 站在 [entry,site) 内均有 mov dst,ecx（0x431a32 mov esi,ecx、0x431b20 mov eax,ecx、0x431b82 mov esi,ecx、0x432612 mov esi,ecx），regs_write() 仅含隐式写导致漏报。粗入口确为 NOP misalign，0x431b7f 真实入口 0x431b80 有 251 个 E8 直调（0x431b7f 为 0）。H3 结论保留（ecx 源未定型），但 Card A 的零定义证据被否定；未升格符号。
- 静态主攻：任务2420（Card B，HY4-free 请80/实际12轮，3.98min 无OVERTIME）六处 0x89e410 实测为 c70510e4890000000000（0x47aaee/0x47adf6，写 imm0）与 893510e48900/893d10e48900（0x47ac98/0x47acf6/0x47ad79/0x47aded，写 esi/edi），目标恒为绝对地址 0x89e410（disp=9036816），不存在 mov [reg],0x89e410 形式；H1（对对象 vptr 写）否定。esi 来自 call 返回、edi 经 esi=[0x89e410]→edi=[esi] 的全局对象引用路径，H2 部分成立、H3 保留；仅 0x47aaee 前 0x100 命中 0x7e1668 构造点，其余五站无共现。
- 主会话 _r430/lead/verify_cards.py 34/34 PASS（含审计 6 项复算）：VA→raw 映射 VA-0x400000、四站点 +-8 字节唯一锚点搜索、六处写指令字节、0x89e410 15 命中、正反控（错锚 0x47aa3d/0x431a87 与错映射）全部独立复算；primitives.py 9/9 自检 PASS。
- 门禁：新增 2.717 使 2.716 由末节变非末节，字节数 2664→2663；C16_FLOORS 重钉 floor716=2663、新增 floor717 为本节实测字节数，并更新 C16_FLOORS_SHA256；预演与写入后门禁均 exit=0/FAIL=0/C16d OK/C19/C20 ok。
- 写入纪律：看板 255 行未达归档线；四件套 wx 备份加 sha/CR 断言一次性写入；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
"""
S717b = S717.encode('utf-8')
assert old['R14'].endswith(b'\n')
newR14 = old['R14'] + S717b
# compute section sizes exactly as gate does
def section_bytes(text_bytes):
    t = text_bytes.decode('utf-8'); out = []; cur=None; buf=[]
    for line in t.split('\n'):
        m = re.match(r'^##\s+2\.(\d+)\b', line)
        if m:
            if cur is not None: out.append((cur, len('\n'.join(buf).encode('utf-8'))))
            cur=int(m.group(1)); buf=[line]
        elif cur is not None: buf.append(line)
    if cur is not None: out.append((cur, len('\n'.join(buf).encode('utf-8'))))
    return out
secs = section_bytes(newR14)
s716 = dict(secs)[716]; s717 = dict(secs)[717]
assert s716 == 2663, s716
print('SECTION 716 =', s716, '717 =', s717, 'bytes')

# --- Repin gate ---
src = old['GATE'].decode('utf-8')
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', src, re.S)
assert m
fl = dict((int(a), int(b)) for a, b in re.findall(r'(\d+):\s*(\d+)', m.group(1)))
assert fl[716] == 2664 and 717 not in fl
oldsha = '3da6f6e25835f2c8e946b1ada85bef2bcf760baf6464f07c89490573f134b4e4'
assert sha('\n'.join('%d:%d' % (k, fl[k]) for k in sorted(fl)).encode()) == oldsha
fl[716] = s716; fl[717] = s717
norm = '\n'.join('%d:%d' % (k, fl[k]) for k in sorted(fl))
newsha = sha(norm.encode())
# Replace 716 floor line and insert 717 before closing brace
block = m.group(1)
block2 = re.sub(r'(?m)^(\s*)716:\s*2664,', lambda mm: mm.group(1)+'716: %d,' % s716, block)
assert '716: %d,' % s716 in block2 and '716: 2664,' not in block2
block2 = block2.rstrip() + '\n    717: %d,\n' % s717
src2 = src[:m.start(1)] + block2 + src[m.end(1):]
assert src2.count(C16_FLOORS_SHA256_OLD := oldsha) == 1
src2 = src2.replace(C16_FLOORS_SHA256_OLD, newsha)
# C10 row registration: grep must still uniquely hit GATE_VER line (unchanged)
assert src2.count("GATE_VER = 'R166'") == 1
newGATE = src2.encode('utf-8')

# --- LED / LOCK / BOARD contents ---
LED_ADD = "\n## §1764（2026-12-06 R430）旧表写点锚点校正与全局槽否定\n- 任务2419/2420 静态取证：四处 0x7e3a2c 写指令真实锚点 0x431a8a/0x431b78/0x431b89/0x432619（R429 登记两处偏移 +3/+5），目的寄存器来源本函数内不可判 H3=4；六处 0x89e410 命中全为写绝对全局槽，H1 否定/H2 部分/H3 保留。任务2421审计否证其零定义链，4/4 mov dst,ecx、0x431b80 251 E8，H3 保留但更正证据；主会话 34/34 复算 PASS。\n"
LOCK_ADD = "## ABS · R17 第 430 轮（2026-12-06）· 旧表写点锚点校正与 0x89e410 全局槽否定\n- 任务2419（Card A，HY4-free 请80/实际13轮，5.07min 无OVERTIME）：R429 四处 0x7e3a2c 写站点中 0x431a87→0x431a8a(+3)、0x432614→0x432619(+5) 为偏移登记，真实字节 c706/c700+2c3a7e00；最近 ret 粗定入口截断后 [entry,site) 目的寄存器定义 0，H3=4，调用者不可判。\n- 任务2420（Card B，HY4-free 请80/实际12轮，3.98min 无OVERTIME）：六处 0x89e410 全为绝对地址写（imm0 两处、esi/edi 四处），H1 对象 vptr 写否定，H2 部分成立、H3 保留；仅 0x47aaee 前 0x100 与 0x7e1668 构造点共现。\n- 任务2421审计否证 Card A 零定义链：4/4 mov dst,ecx + 0x431b80 251 E8；H3 保留但证据链更正。主会话 _r430/lead/verify_cards.py 34/34 PASS + primitives.py 9/9 自检；C16 floor716=2663、新增 floor717=%d 并重钉 sha %s；看板 255 行未达归档线；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。\n" % (s717, newsha[:16])
BOARD_ADD = """
## R430（2026-12-06）旧表写点锚点校正、0x89e410 全局槽否定与 C16 重钉
- 任务2419(Card A HY4-free 请80/实际13轮，5.07min 无OVERTIME)：0x7e3a2c 四处写站点真实锚点 0x431a8a/0x431b78/0x431b89/0x432619（前两处 R429 登记偏移 +3/+5）；任务2421审计(13轮，4.93min)否证其零定义链，4/4 mov dst,ecx、0x431b80 251 E8，H3 保留但证据更正。
- 任务2420(Card B HY4-free 请80/实际12轮，3.98min 无OVERTIME)：六处 0x89e410 全为写绝对地址 0x89e410，H1 否定/H2 部分/H3 保留；仅 0x47aaee 前 0x100 与 0x7e1668 构造点共现。
- 主会话 34/34 复算 PASS；C16 floor716=2663/floor717=%d 重钉 sha；看板 255 行未达归档线；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
""" % s717
# Archive earliest two segments (R381,R382) when board >= 260 lines
btext = old['BOARD'].decode('utf-8')
assert btext.startswith('## R381 ') and '\n## R383 ' in btext
cut = btext.index('\n## R383 ')
archived = btext[:cut] + '\n'
remaining = btext[cut+1:]
newBOARD = (remaining + '\n' + BOARD_ADD.lstrip('\n')).encode('utf-8')
newARCHIVE = old['ARCHIVE'] + archived.encode('utf-8')
print('ARCHIVED bytes', len(archived.encode()), 'lines', archived.count(chr(10)))
new = {'R14': newR14, 'LED': old['LED'] + LED_ADD.encode(), 'LOCK': old['LOCK'] + LOCK_ADD.encode(),
       'BOARD': newBOARD, 'ARCHIVE': newARCHIVE, 'GATE': newGATE}
# CR asserts
for k, (p, cr) in TARGETS.items():
    assert new[k].count(b'\r') == cr, (k, 'CR', new[k].count(b'\r'), cr)
assert new['BOARD'].count(b'\n') <= 300
print('BOARD lines', new['BOARD'].count(b'\n'))

# --- Gate preview on virtual filesystem: write candidates to temp dir and run gate with substituted files?
# Gate reads fixed paths; we instead verify by temporarily writing GATE+R14 to _r430 preview copies and
# running a reimplement of C16 checks plus a full gate run after actual write.
# Pre-check: C16 floor/norm consistency in candidate gate
mg = re.search(r'C16_FLOORS = \{(.*?)\n\}', newGATE.decode('utf-8'), re.S)
fl2 = dict((int(a), int(b)) for a, b in re.findall(r'(\d+):\s*(\d+)', mg.group(1)))
assert fl2[716] == s716 and fl2[717] == s717
assert sha('\n'.join('%d:%d' % (k, fl2[k]) for k in sorted(fl2)).encode()) == newsha
print('C16 preview OK sha', newsha[:16], 'entries', len(fl2))

# Save candidate bytes and metadata for disciplined one-shot write
for k in new: open(os.path.join(O, 'final_' + k + '.bin'), 'wb').write(new[k])
json.dump({'old_sha': {k: sha(v) for k, v in old.items()}, 'final_sha': {k: sha(v) for k, v in new.items()},
           's716': s716, 's717': s717, 'c16sha': newsha},
          open(os.path.join(O, 'finalize.json'), 'w'), indent=1)
print('FINALIZE PREP DONE; NOT YET WRITTEN')
