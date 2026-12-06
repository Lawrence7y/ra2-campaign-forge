from pathlib import Path
import datetime, hashlib, os

root = Path('/home/t628/projects/ra2-campaign-forge')
base = root/'R17_LEAD_BASELINE'
targets = {
    'R14': (root/'lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'LED': (root/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK': (root/'lead/LEAD_LOCK', 137),
    'BOARD': (root/'lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
pre = {}
for tag, (p, cr) in targets.items():
    b = p.read_bytes()
    assert b.count(b'\r') == cr, (tag, 'pre CR', b.count(b'\r'), cr)
    pre[tag] = (b, hashlib.sha256(b).hexdigest(), cr)

r14 = '''
## 2.692（R405 · 2026-12-06）

- R405 静态主攻 · 0x407b61 双 vtable 常数身份（任务2335，HY4-free 请求80/实际17轮，4.2min，无 OVERTIME）裁决 H1：0x7f0904 与 0x7e16b0 均在 .rdata，0x40 字节内 16 个 dword 全部指向可执行 .text；两表地址差 0xf254、16 槽中 13 槽不同、slot 0x28 目标分别为 0x65cf00（字节 568bf1）与 0x473ba0（字节 8b4158）。out/reverse/symbols.json 显式标注 0x7f0904=RawFileClass（vfunc[10]=0065CF00）、0x7e16b0=CCFileClass（vfunc[10]=00473BA0，bases 含 RawFileClass），排除误读与相邻子对象解释。构造子 0x65ca80 含 0x7f0904 立即数 1 次、0x4739f0 含 0x7e16b0 立即数 2 次；写入点 0x407bcd/0x407c0d mov [esi+0x7c],eax，之后 0x407c6b mov eax,[ecx]、0x407c6e call [eax+0x28]；未给出 vfunc[10] 方法名，仅静态槽目标函数地址。
- R405 静态主攻 · 0x7208c8 缓存槽写入来源（任务2336，HY4-free 请求80/实际47轮，3.75min，无 OVERTIME）裁决 H2：0x7208c8 ecx=&[esp+0x18] 时 [ecx+0x14]=[esp+0x2c]，0x720830 函数内只有 3 条 lea 无直接 mov 写；槽由 0x408610 写入：0x7208af lea edx,[esp+0x18] → 0x7208b8 call 0x408610 → 0x40861f mov ebx,edx → 0x408798/0x4087b6/0x4087c3 mov [ebx+0x14],eax。eax 来自 0x408795 mov eax,[esi+8] 及后续字段乘除，是 WAVEFORMATEX 派生整数而非指针。0x7208e1 mov edx,[ebp] 把 fstp 前的 edx 重载为另一对象基址，0x7208ec fstp [edx+0x284] 与 0x408560 的 ecx/edx 入参无关。E8 全段扫描：0x408560 仅 1 处（0x7208ce），0x7c9380 共 6 处（0x408585/0x7208dc/0x7ce869/0x7d277a/0x7d47ce/0x7ddacc）。主会话 _r405/lead/lead_recompute.json 84/84 PASS。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
led = '''
## §1739（R405 · 2026-12-06）

- R405 静态主攻双卡+主会话独立复算收口：任务2335（HY4-free 17轮，4.2min，无 OVERTIME）裁决 0x7f0904=RawFileClass、0x7e16b0=CCFileClass 两套不同 vtable（H1），13/16 槽不同、slot 0x28 分别为 0x65cf00/0x473ba0，符号表显式命中；任务2336（HY4-free 47轮，3.75min，无 OVERTIME）裁决 [ecx+0x14] 由 0x408610 内 0x408798/0x4087b6/0x4087c3 写入、为 WAVEFORMATEX 派生整数非指针（H2），fstp [edx+0x284] 的 edx 由 0x7208e1 重载。主会话 _r405/lead/lead_recompute.json 84/84 PASS，E8 扫描 0x408560 1 处/0x7c9380 6 处。看板 253 行无需归档；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
lock = '''
## AAT · R17 第 405 轮（2026-12-06）· 双 vtable 身份与缓存槽写入来源字节实证

- 任务2335(Card A，HY4-free 请求80/实际17轮，4.2min，无OVERTIME)：H1，0x7f0904=RawFileClass、0x7e16b0=CCFileClass，均在.rdata且0x40内16槽全指向.text；地址差0xf254、13/16槽不同、slot 0x28为0x65cf00/0x473ba0；构造子0x65ca80/0x4739f0含对应立即数，写入点0x407bcd/0x407c0d。
- 任务2336(Card B，HY4-free 请求80/实际47轮，3.75min，无OVERTIME)：H2，[ecx+0x14]=[esp+0x2c]由0x408610内0x408798/0x4087b6/0x4087c3 mov [ebx+0x14],eax写入，来源为WAVEFORMATEX派生整数非指针；0x7208e1 mov edx,[ebp]重载后0x7208ec fstp [edx+0x284]写另一对象字段。
- 主会话_r405/lead/lead_recompute.json 84/84 PASS；E8扫描0x408560 1处/0x7c9380 6处；看板253行无需归档；wx备份+SHA/CR断言写入§2.692/§1739/AAT第405轮/R405记录；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
board = '''
## R405（2026-12-06）双 vtable 身份与缓存槽写入来源

- 2335(Card A HY4-free 17轮/4.2min无OVERTIME)：H1，0x7f0904=RawFileClass、0x7e16b0=CCFileClass，两表. rdata 内13/16槽不同、slot 0x28为0x65cf00/0x473ba0，符号表显式命中。
- 2336(Card B HY4-free 47轮/3.75min无OVERTIME)：H2，[ecx+0x14]由0x408610内三处mov [ebx+0x14],eax写入，为WAVEFORMATEX派生整数非指针；fstp前edx由0x7208e1重载。
- 主会话复算84/84 PASS，E8扫描0x408560 1处/0x7c9380 6处；看板253行无需归档；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
adds = {'R14': r14, 'LED': led, 'LOCK': lock, 'BOARD': board}
for tag, (p, cr) in targets.items():
    old, sha, _ = pre[tag]
    add = adds[tag].encode('utf-8')
    assert b'\r' not in add
    bak = base/('R405_%s_%s_%s.wx.bak' % (tag, stamp, sha[:12]))
    with bak.open('xb') as f:
        f.write(old)
    assert hashlib.sha256(bak.read_bytes()).hexdigest() == sha
    new = old + add
    with p.open('wb') as f:
        f.write(new)
    chk = p.read_bytes()
    assert chk == new
    assert hashlib.sha256(chk[:len(old)]).hexdigest() == sha
    assert chk.count(b'\r') == cr
    print(tag, 'backup', bak.name, 'old', len(old), 'new', len(chk), 'CR', chk.count(b'\r'))
board_lines = (targets['BOARD'][0]).read_bytes().count(b'\n')
print('BOARD_LINES', board_lines)
assert board_lines <= 300
