from pathlib import Path
import hashlib, time, json

root = Path('/home/t628/projects/ra2-campaign-forge')
base = root / 'R17_LEAD_BASELINE'
r14 = root / 'lead/next_re_20261117_r14'
targets = {
    'R14': (r14 / 'R14_COMMON.md', 1081),
    'LED': (root / 'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK': (root / 'lead/LEAD_LOCK', 137),
    'BOARD': (r14 / 'STATUS_BOARD.md', 0),
    'ARCHIVE': (r14 / 'BOARD_ARCHIVE.md', 2952),
}
stamp = time.strftime('%Y%m%dT%H%M%S')
pre = {}
for tag, (p, cr) in targets.items():
    b = p.read_bytes()
    assert b.count(b'\r') == cr, (tag, 'pre CR', b.count(b'\r'), cr)
    pre[tag] = (b, hashlib.sha256(b).hexdigest(), cr)

rc = json.load((root / '_r407/lead/lead_recompute.json').open())
assert rc['pass'] == rc['total'] == 69, (rc['pass'], rc['total'])

r14_add = '''
## 2.694（R407 · 2026-12-06）

- R407 静态主攻 · 0x7207f0 内 edi/ebx/esi 链（任务2341，HY4-free 请求80/实际49轮，5.48min，无 OVERTIME）裁决 H1+H4：0x7207ff mov edi,ecx 是入口后 edi 唯一写入点；0x720821 mov eax,[edi+0x24] 取元素数，0x720830 mov eax,[edi+0x18] 取数组基址；0x720824 xor ebx,ebx → 0x720833 lea esi,[ebx*4] → 0x720925 inc ebx → 0x720926 cmp ebx,eax → 0x720928 jl 0x720830 构成下标循环；0x7208c1 mov ebp,[edi+0x18] / 0x7208cc add ebp,esi / 0x7208e1 mov edx,[ebp] / 0x7208ec fstp dword ptr [edx+0x284] 闭合。入口 0x7207f0、出口 0x720938，detail 90 条；符号表目标地址直接命中 0，不猜字段名。
- R407 静态主攻 · 0x408610 内 [ebx+0x10] 初值与 sar 条件（任务2342，HY4-free 请求80/实际29轮，4.05min，无 OVERTIME）裁决 H1+H5：0x40876a mov dword ptr [ebx+0x10],2 与 0x408789 mov [ebx+0x10],ecx 证明函数内写入；0x40879b mov eax,[ebx+0x10] 后 0x4087a1 mov ecx,[esi+4] 装载，但 0x4087b0 mov ecx,[ebx+4] 在比较前改写，故 0x4087b3 cmp ecx,1 / 0x4087bb cmp ecx,2 与 0x4087c0 sar eax,2 的条件来自 [ebx+4] 而非 [esi+4]。0x408610..0x4087d0 内 894310=0 / 894314=3；.text 原始 894310=18 / 894314=35；反控 0x40879c=inc ebx。符号表零命中，不把 cmp 1/2 猜成 PCM/ADPCM。
- R407 门禁只读审计（任务2343，HY4-free 请求80/实际15轮，3.23min，无 OVERTIME）现态复测 2 FAIL：C16 section 348 13706<13708、350 12664<12676；C16b 未钉 277>2（416..693，582 缺号）。审计员 H1 截断说被主会话复算否证：evidence.json 的 tail 字符串统一截到 200 字符，实际 R14_COMMON 第19951/20003行完整结束于句号；两节属自然小幅收缩，应走显式重钉而非恢复正文。C16_FLOORS 403 项、钉值 73e67ae6... 当前 OK；不改门禁，仅留待单独重钉轮。主会话 _r407/lead/lead_recompute.json 69/69 PASS。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
led_add = '''
## §1741（R407 · 2026-12-06）

- R407 静态主攻双卡+门禁只读审计+主会话独立复算：任务2341（HY4-free 49轮，5.48min）裁决 0x7207f0 内 edi=ecx 对象自有数组与 ebx 自增下标循环；任务2342（HY4-free 29轮，4.05min）裁决 [ebx+0x10] 函数内初值写入与 sar 条件在 0x4087b0 被 [ebx+4] 改写；任务2343（HY4-free 15轮，3.23min）复测 check_disc.py 2 FAIL，主会话否证截断说并判为自然收缩需显式重钉。主会话 _r407/lead/lead_recompute.json 69/69 PASS。看板 265 行先归档 R359/R360 两段，追加后 260 行；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
lock_add = '''
## AAV · R17 第 407 轮（2026-12-06）· 数组下标循环与 sar 条件改写字节实证

- 任务2341(Card A，HY4-free 请求80/实际49轮，5.48min，无OVERTIME)：H1+H4，0x7207ff mov edi,ecx 唯一写edi，0x720821 [edi+0x24]元素数、0x720830 [edi+0x18]数组基址；0x720824 xor ebx,ebx→0x720833 lea esi,[ebx*4]→0x720925 inc ebx→0x720926 cmp ebx,eax→0x720928 jl闭合；0x7208c1/0x7208cc/0x7208e1/0x7208ec 写链不变。
- 任务2342(Card B，HY4-free 请求80/实际29轮，4.05min，无OVERTIME)：H1+H5，0x40876a/0x408789 写[ebx+0x10]；0x4087a1装[esi+4]后0x4087b0 mov ecx,[ebx+4]改写，sar eax,2条件来自[ebx+4]；894310窗口0/全段18，894314窗口3/全段35，反控0x40879c=inc ebx。
- 任务2343(Audit，HY4-free 请求80/实际15轮，3.23min，无OVERTIME)：现态2 FAIL复测；审计H1截断说被主会话否证（200字符显示截断，实际行完整），裁定自然收缩需显式重钉；本轮不改门禁。主会话_r407/lead/lead_recompute.json 69/69 PASS；看板归档最早2段后追加260行；wx备份+SHA/CR断言写入§2.694/§1741/AAV第407轮/R407记录；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
board_add = '''
## R407（2026-12-06）数组下标循环与 sar 条件改写

- 2341(Card A HY4-free 49轮/5.48min无OVERTIME)：H1+H4，0x7207f0内edi=ecx对象自有数组、0x720833 lea esi,[ebx*4]、0x720925/0x720926/0x720928构成下标循环；0x7208c1/0x7208cc/0x7208e1/0x7208ec写链不变。
- 2342(Card B HY4-free 29轮/4.05min无OVERTIME)：H1+H5，0x40876a/0x408789写[ebx+0x10]，0x4087b0 mov ecx,[ebx+4]改写sar条件；894310窗口0/全段18，894314窗口3/全段35。
- 2343(Audit HY4-free 15轮/3.23min无OVERTIME)：现态2 FAIL复测；截断说被主会话否证，自然收缩需显式重钉；本轮不改门禁。主会话复算69/69 PASS；看板归档最早2段后追加260行；四件套CR OK；未启动gamemd、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''
adds = {'R14': r14_add, 'LED': led_add, 'LOCK': lock_add, 'BOARD': board_add}

board_lines = pre['BOARD'][0].splitlines(keepends=True)
assert len(board_lines) == 265, len(board_lines)
assert board_lines[0].startswith(b'\n') and board_lines[1].startswith(b'## R359')
assert board_lines[5].startswith(b'## R360') and board_lines[11].startswith(b'## R361')
archive_bytes = b''.join(board_lines[:11])
archive_old = pre['ARCHIVE'][0]
archive_new = archive_old + archive_bytes
assert archive_new.count(b'\r') == 2952
board_base = b''.join(board_lines[11:])
board_new = board_base + board_add.encode('utf-8')
assert board_new.count(b'\r') == 0
assert len(board_new.splitlines()) == 260, len(board_new.splitlines())

# wx backups for archive, board, and three other files
for tag in ('ARCHIVE', 'BOARD', 'R14', 'LED', 'LOCK'):
    old, sha, _ = pre[tag]
    bak = base / ('R407_%s_%s_%s.wx.bak' % (tag, stamp, sha[:12]))
    with bak.open('xb') as f:
        f.write(old)
    assert hashlib.sha256(bak.read_bytes()).hexdigest() == sha

for tag, new in (('ARCHIVE', archive_new), ('BOARD', board_new)):
    p = targets[tag][0]
    with p.open('wb') as f:
        f.write(new)
    assert p.read_bytes() == new

for tag in ('R14', 'LED', 'LOCK'):
    old, sha, cr = pre[tag]
    add = adds[tag].encode('utf-8')
    assert b'\r' not in add
    new = old + add
    assert new.count(b'\r') == cr, (tag, new.count(b'\r'), cr)
    p = targets[tag][0]
    with p.open('wb') as f:
        f.write(new)
    chk = p.read_bytes()
    assert chk == new and chk[:len(old)] == old
    assert hashlib.sha256(chk[:len(old)]).hexdigest() == sha

final = {}
for tag, (p, cr) in targets.items():
    b = p.read_bytes()
    assert b.count(b'\r') == cr, (tag, b.count(b'\r'), cr)
    final[tag] = {'bytes': len(b), 'cr': b.count(b'\r'), 'sha256': hashlib.sha256(b).hexdigest()}
final['BOARD_LINES'] = len(targets['BOARD'][0].read_bytes().splitlines())
assert final['BOARD_LINES'] <= 300
print(json.dumps(final, indent=1))
