from pathlib import Path
import datetime, hashlib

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
## 2.693（R406 · 2026-12-06）

- R406 静态主攻 · 0x408610 内 [esi+8] 到 [ebx+0x14] 数据流（任务2338，HY4-free 请求80/实际31轮，5.13min，无 OVERTIME）裁决 H1：0x4086cd push 0x12 / 0x4086cf call 0x7c9430 / 0x4086d4 mov esi,eax 确立 esi 为 18 字节 WAVEFORMATEX 缓冲基址；按标准布局对照，[esi+2]/[esi+4]/[esi+8] 分别落在 nChannels/nSamplesPerSec/nAvgBytesPerSec 偏移槽（symbols.json 对字段名命中为 0，字段名仅作标准布局对照）。0x408795 mov eax,[esi+8] → 0x408798 mov [ebx+0x14],eax；覆写链 0x40879b mov eax,[ebx+0x10] → 0x40879e imul eax,edx → 0x4087a1 mov ecx,[esi+4] → 0x4087aa imul eax,ecx → 0x4087b6 mov [ebx+0x14],eax；再 0x4087b3 cmp ecx,1 / 0x4087bb cmp ecx,2，命中则 0x4087c0 sar eax,2 → 0x4087c3 mov [ebx+0x14],eax。0x408600..0x4087d0 窗口 894314 写 3 处；反控 0x408796 解码 inc esi。主会话 _r406/lead/lead_recompute.json 43 项 A 检查全 PASS。
- R406 静态主攻 · 0x7208e1 [ebp] 对象类型与 esi 索引语义（任务2339，HY4-free 请求80/实际30轮，3.32min，无 OVERTIME）裁决：主裁决 H2（[ebp] 为二级指针容器，非 vtable 对象），esi 语义 H3（元素索引乘 4 字节缩放）。0x7208c1 mov ebp,[edi+0x18] 装载数组基址，0x720833 lea esi,[ebx*4]（0x7207f0..0x7208cc 窗口内 esi 唯一且最后一次写入）提供 4 字节缩放，0x7208cc add ebp,esi，0x7208e1 mov edx,[ebp] 解引用得数据指针，0x7208ec fstp dword ptr [edx+0x284] 写实例字段。窗口 0x7208c1..0x7208ec 无 mov eax,[ebp]/call [eax+imm] 虚调、无 push ebp 作 this 传入，排除 H1；0x72087e mov ecx,[ebp] 同函数前段相同模式用于 [ecx+0x28a] 字节写，佐证二级指针容器。.text 内 8b5500 原始命中 710 处，逐条 detail 均为 mov edx,[ebp]。反控 0x7208e2 解码 push ebp。符号表相关地址命中为 0，只写静态地址不猜具体类型名。主会话 _r406/lead/lead_recompute.json 25 项 B 检查全 PASS，总计 82/82 PASS。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
led = '''
## §1740（R406 · 2026-12-06）

- R406 静态主攻双卡+主会话独立复算收口：任务2338（HY4-free 31轮，5.13min，无 OVERTIME）裁决 0x408610 fmt 分支 esi 为 18 字节 WAVEFORMATEX 缓冲，[esi+8] 落 nAvgBytesPerSec 偏移槽，0x408795/0x408798/0x4087b6/0x4087c3 构成缓存槽写入与两次覆写链（H1）；任务2339（HY4-free 30轮，3.32min，无 OVERTIME）裁决 0x7208e1 [ebp] 为二级指针容器非 vtable 对象（H2），esi 由 0x720833 lea esi,[ebx*4] 提供 4 字节缩放（H3），0x7208ec fstp [edx+0x284] 写实例字段。主会话 _r406/lead/lead_recompute.json 82/82 PASS。看板 259 行无需归档，追加后 264 行；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
lock = '''
## AAU · R17 第 406 轮（2026-12-06）· WAVEFORMATEX 字段写入链与二级指针容器缩放索引实证

- 任务2338(Card A，HY4-free 请求80/实际31轮，5.13min，无OVERTIME)：H1，0x4086cd push 0x12 / 0x4086cf call 0x7c9430 / 0x4086d4 mov esi,eax 确立18字节缓冲；[esi+8]落WAVEFORMATEX nAvgBytesPerSec偏移槽；0x408795→0x408798写[ebx+0x14]，0x4087b6乘积覆写、0x4087c3条件sar eax,2覆写；窗口894314写3处，反控0x408796=inc esi。
- 任务2339(Card B，HY4-free 请求80/实际30轮，3.32min，无OVERTIME)：主裁H2，0x7208e1 [ebp]为二级指针容器非vtable对象（窗口无虚调/无push ebp作this）；esi语义H3，0x720833 lea esi,[ebx*4]为窗口内唯一且最后写入，0x7208cc add ebp,esi后0x7208e1 mov edx,[ebp]、0x7208ec fstp [edx+0x284]；8b5500全段710处；反控0x7208e2=push ebp。
- 主会话_r406/lead/lead_recompute.json 82/82 PASS；看板259行无需归档、追加后264行；wx备份+SHA/CR断言写入§2.693/§1740/AAU第406轮/R406记录；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
board = '''
## R406（2026-12-06）WAVEFORMATEX 字段写入链与二级指针容器缩放索引

- 2338(Card A HY4-free 31轮/5.13min无OVERTIME)：H1，0x408610 fmt分支esi为18字节WAVEFORMATEX缓冲，[esi+8]落nAvgBytesPerSec偏移槽；0x408795/0x408798/0x4087b6/0x4087c3缓存槽写入与两次覆写链。
- 2339(Card B HY4-free 30轮/3.32min无OVERTIME)：H2+H3，0x7208e1 [ebp]为二级指针容器非vtable对象；esi由0x720833 lea esi,[ebx*4]缩放，0x7208cc add ebp,esi，0x7208ec fstp [edx+0x284]；8b5500全段710处。
- 主会话复算82/82 PASS；看板259行无需归档；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
adds = {'R14': r14, 'LED': led, 'LOCK': lock, 'BOARD': board}
for tag, (p, cr) in targets.items():
    old, sha, _ = pre[tag]
    add = adds[tag].encode('utf-8')
    assert b'\r' not in add
    bak = base/('R406_%s_%s_%s.wx.bak' % (tag, stamp, sha[:12]))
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
