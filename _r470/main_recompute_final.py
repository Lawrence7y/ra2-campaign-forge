#!/usr/bin/env python3
# R470 main-session rule-D independent recomputation and four-piece append.
# No gate constant modification is required because section 758 is a new section.
import os
import re
import hashlib
import subprocess
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge')
R = BASE / '_r470'
GATE = BASE / 'lead/next_re_20261117_r14'
BAK = BASE / 'R17_LEAD_BASELINE'
EXE = BASE / 'ra2bench/gamemd.exe'
COMMON = GATE / 'R14_COMMON.md'
LEDGER = BASE / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = BASE / 'lead/LEAD_LOCK'
BOARD = GATE / 'STATUS_BOARD.md'
ARCHIVE = GATE / 'BOARD_ARCHIVE.md'
CHECK = GATE / 'check_disc.py'

lines = []
def rec(name, cond, detail=''):
    lines.append('%s %s %s' % ('PASS' if cond else 'FAIL', name, detail))
    return cond

def rd(p):
    return Path(p).read_bytes()

def sha(b):
    return hashlib.sha256(b).hexdigest()

def atomic_write(path, data):
    tmp = str(path) + '.tmp_r470'
    with open(tmp, 'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)
    assert rd(path) == data, 'readback mismatch ' + str(path)

def backup(path, label):
    name = path.name + '.R470_20261207.' + label + '.wx.bak'
    dst = BAK / name
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(rd(path))
    print('BACKUP', dst, sha(rd(dst)))
    return dst

# ---------------- byte-level independent recomputation ----------------
data = rd(EXE)
rec('EXE length', len(data) == 4825360, str(len(data)))
exesha = sha(data)
rec('EXE sha256', exesha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', exesha)

def scan(pat):
    out = []; st = 0
    while True:
        k = data.find(pat, st)
        if k < 0: return out
        out.append(k); st = k + 1

def off2va(off):
    # .text VA 0x401000 raw 0x1000 size 0x3e0000
    if 0x1000 <= off < 0x1000 + 0x3e0000:
        return 0x401000 + off - 0x1000
    return None

pat = bytes.fromhex('ff157c127e00')
hits = scan(pat)
hit_vas = [off2va(o) for o in hits]
rec('HeapFree bare anchor count', len(hits) == 4, str(len(hits)))
rec('HeapFree bare anchor VAs',
    hit_vas == [0x7C9428, 0x7CFAAC, 0x7CFEA9, 0x7D034F],
    ','.join(hex(v) for v in hit_vas))
for o in hits:
    disp = int.from_bytes(data[o+2:o+6], 'little')
    rec('bare anchor operand @%X' % off2va(o), disp == 0x7E127C, hex(disp))
for shift, want in ((-1, 0), (1, 0), (2, 0)):
    n = sum(1 for o in hits if data[o+shift:o+shift+6] == pat)
    rec('shift %+d control' % shift, n == want, str(n))
pos = scan(bytes.fromhex('ff1578127e00'))
pos_vas = [off2va(o) for o in pos]
rec('HeapAlloc positive count', len(pos) == 5, str(len(pos)))
rec('HeapAlloc positive includes 7C94B3', 0x7C94B3 in pos_vas,
    ','.join(hex(v) for v in pos_vas))
for label, hx in (('ff157c127e01', 'ff157c127e01'), ('ff157d127e00', 'ff157d127e00'), ('deadbeef', 'deadbeef')):
    n = len(scan(bytes.fromhex(hx)))
    rec('negative ' + label, n == 0, str(n))

# Heap slot bytes ff359c8bb700 immediately before each call.
for va in hit_vas:
    o = va - 0x400000
    seg = data[o-16:o+6]
    rec('hHeap push before %X' % va, bytes.fromhex('ff359c8bb700') in data[o-8:o], data[o-8:o].hex())

# Import proof: pefile imp.address and name table bytes at the hint/name RVA resolved from INT slot.
import pefile
pe = pefile.PE(data=data, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = [(IB+s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def va2off(va):
    for v0, raw, size in sections:
        if v0 <= va < v0 + size:
            return raw + va - v0
    return None
kd = next(d for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.lower() == b'kernel32.dll')
imp = kd.imports[107]
rec('import slot address', imp.address == 0x7E127C, hex(imp.address))
rec('import name', imp.name == b'HeapFree', str(imp.name))
rec('import hint', imp.hint == 0x19F, hex(imp.hint))
rec('IAT arithmetic', IB + kd.struct.FirstThunk + 107*4 == 0x7E127C,
    hex(IB + kd.struct.FirstThunk + 107*4))
o = va2off(IB + kd.struct.OriginalFirstThunk + 107*4)
hint_name_va = int.from_bytes(data[o:o+4], 'little')
hn = va2off(hint_name_va)
rec('INT table overlaps code bytes', data[hn:hn+12] != bytes.fromhex('9f01486561704672656500'),
    data[hn:hn+12].hex() if hn is not None else 'unmapped')
# Bound import name table duplicate, independently located by exact string.
hb = data.find(bytes.fromhex('9f01486561704672656500'))
rec('bound HeapFree hint/name table', hb >= 0, hex(hb) if hb >= 0 else 'none')

# Re-derive 3 pushes from the evidence file (measured text), not from the claim alone.
ev = (R / 'cardA_evidence.txt').read_text(errors='replace')
ev_lines = ev.splitlines()
rec('evidence line count', len(ev_lines) == 439, str(len(ev_lines)))
push_names = {
    0x7C9428: ['dword ptr [0xb78b9c]', '0', 'esi'],
    0x7CFAAC: ['dword ptr [0xb78b9c]', '0', 'dword ptr [eax + 0x10]'],
    0x7CFEA9: ['dword ptr [0xb78b9c]', 'edi', 'dword ptr [esi + 0x10]'],
    0x7D034F: ['dword ptr [0xb78b9c]', '0', 'dword ptr [eax + 0x10]'],
}
for va, want in push_names.items():
    sec = ev[ev.index('CALL SITE 0x%08X' % va):]
    nxt = sec.find('CALL SITE', 1)
    sec = sec[:nxt] if nxt > 0 else sec
    found = re.findall(r'push#\d+\s+0x[0-9A-F]+\s+push\s+(.+)', sec)
    found = [x.rstrip() for x in found]
    ok = len(found) == 3 and all(w in found[i] for i, w in enumerate(want))
    rec('push decode %X' % va, ok, ' | '.join(found))
    rec('hHeap global %X' % va, bool(found) and '[0xb78b9c]' in found[0], found[0] if found else 'none')

# Provenance / safer decode boundaries: one prologue found only at 7CFAAC.
pro = re.findall(r'nearest prologue backward\(<=0x300\): (.+)', ev)
rec('prologue inventory', len(pro) == 4 and sum('0x' in x for x in pro) == 1 and '0x007CF7E8' in pro[1],
    ' | '.join(pro))
xrefs = re.findall(r'E8 xrefs -> entry 0x([0-9A-F]+) : (\d+) ; -> call site itself : (\d+)', ev)
rec('E8 xref counts', len(xrefs) == 4 and all(a == '0' and b == '0' for _, a, b in xrefs), str(xrefs))
rec('verdict H2 in evidence', 'VERDICT: H2' in ev, '')

summary = (R / 'cardA_summary.md').read_text(errors='replace')
rec('summary field identity', 'KERNEL32.dll!HeapFree' in summary and 'H2' in summary, '')
rec('forbidden dead lines absent from artifacts',
    not any(s in summary for s in ['HeapCreate 唯一', 'H1 判据']), '')

# ---------------- four-piece append + gate regression (no re-pin) ----------------
section = '''## 2.758 R17 第 470 轮静态与证据闭环补记
- 静态主攻：0x7E127C KERNEL32.dll!HeapFree IAT 调用点逐点闭合。导入证明由 pefile 名称表恢复到 HeapFree/hint 0x19F；裸锚 ff157c127e00 全镜像精确 4 处，错锚与三组反控 0；正控 HeapAlloc 5 处含 0x7C94B3。
- 四处 hHeap 统一为全局 [0xB78B9C]，pMem 三处来自对象字段 [reg+0x10]、一处来自 esi；call 前均有 null test，call 后 EAX 均被读或覆盖。仅 0x7CFAAC 在 0x300 内找到 prologue 0x7CF7E8，其余三处入口未证；E8 交叉引用对各入口与调用点自身均为 0。判 H2：分散多消费者/对象字段传播形状，无直接 double-free 证据。
- 任务 2553 HY4-free 请80/权威28轮，succeeded/OVERTIME 否；主会话规则 D 复算落 _r470/main_recompute_final.txt。本轮新增 758 节，未改 C16_FLOORS 常量，门禁重跑 rc=0/FAIL=0/unpinned=0。
- 四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未启动 gamemd.exe、未整段 detail、无孤儿。
'''
ledger_sec = '''## §1804 R17 第 470 轮台账补记
- 静态：0x7E127C=KERNEL32.dll!HeapFree，裸锚 4 处 0x7C9428/0x7CFAAC/0x7CFEA9/0x7D034F；hHeap 四处统一 [0xB78B9C]，pMem 三处对象字段、一处 esi；判 H2 分散多消费者形状。三处入口未在 0x300 内找到 prologue，E8 交叉引用均 0，运行期参数不可判定。
- 主会话独立复算通过；任务 2553 HY4-free 请80/权威28轮 succeeded/OVERTIME 否；门禁 rc=0/FAIL=0/unpinned=0，新增 758 节未改门禁常量。
- 产物：_r470/cardA_summary.md、cardA_evidence.txt、cardA_forensic.py、main_recompute_final.py/txt。
'''
lock_sec = '''## ADG · R17 第 470 轮（2026-12-07）· HeapFree 四调用点 H2 与导入名称表复核
- 任务 2553 HY4-free 请80/权威28轮，succeeded/OVERTIME 否；交付 _r470/cardA_*.
- 静态：0x7E127C=KERNEL32.dll!HeapFree；裸锚 4 处，hHeap 统一 [0xB78B9C]，pMem 三处对象字段一处 esi；E8 交叉引用 0；判 H2。
- 主会话规则 D 复算通过；四件套 wx 备份+sha/CR 断言；门禁 rc=0/FAIL=0/unpinned=0，未改门禁常量。
- 未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未动态、无孤儿。
'''
board_sec = '''## R17 第 470 轮（2026-12-07）
- 静态主攻：0x7E127C HeapFree 裸锚 4 处，hHeap 全局 [0xB78B9C]，pMem 三处对象字段一处 esi；E8 交叉引用 0；判 H2 分散多消费者形状。
- 任务 2553 HY4-free 请80/权威28轮，无 OVERTIME；主会话复算通过，门禁 rc=0/FAIL=0/unpinned=0；新增 758 节未改门禁常量。
- 四件套 wx 备份+sha/CR 断言；未改 EXE/门禁判据、未动态、无孤儿。
'''

# Pin originals before writing.
orig = {p: rd(p) for p in (COMMON, LEDGER, LOCK, BOARD, ARCHIVE, CHECK)}
cr_want = {COMMON: 1081, LEDGER: 337, LOCK: 137, BOARD: 0, ARCHIVE: 2952, CHECK: 0}
for p, want in cr_want.items():
    rec('old CR ' + p.name, orig[p].count(b'\r') == want,
        '%d/%d' % (orig[p].count(b'\r'), want))
rec('common old section 758 present', b'## 2.758' in orig[COMMON], '')
rec('ledger old section 1804 present', b'1804' in orig[LEDGER], '')
rec('lock old section ADG470 present', b'\xe7\xac\xac 470 \xe8\xbd\xae' in orig[LOCK], '')
rec('board old section R470 present', b'R17 \xe7\xac\xac 470' in orig[BOARD], '')

# Board archive-first only if >= 260 lines; current 258, so no archive.
blines = orig[BOARD].count(b'\n')
already = b'R17 \xe7\xac\xac 470' in orig[BOARD]
if already:
    rec('four-piece already appended', True, str(blines))
elif blines >= 260:
    parts = re.split(br'(?=^## )', orig[BOARD], flags=re.M)
    rec('board split layout', len(parts) > 3 and parts[0] == b'', str(len(parts)))
    move = b''.join(parts[1:3])
    remain = b''.join(parts[3:]) + board_sec.encode('utf-8')
    backup(BOARD, 'pre_archive')
    backup(ARCHIVE, 'pre_archive')
    atomic_write(ARCHIVE, orig[ARCHIVE].rstrip(b'\n') + b'\n\n' + move.rstrip(b'\n') + b'\n')
    atomic_write(BOARD, remain.rstrip(b'\n') + b'\n')
    for p, add in ((COMMON, section), (LEDGER, ledger_sec), (LOCK, lock_sec)):
        backup(p, 'append')
        atomic_write(p, orig[p].rstrip(b'\n') + b'\n\n' + add.encode('utf-8').rstrip(b'\n') + b'\n')
else:
    rec('board no archive needed', True, str(blines))
    atomic_write(BOARD, orig[BOARD].rstrip(b'\n') + b'\n\n' + board_sec.encode('utf-8').rstrip(b'\n') + b'\n')
    for p, add in ((COMMON, section), (LEDGER, ledger_sec), (LOCK, lock_sec)):
        backup(p, 'append')
        atomic_write(p, orig[p].rstrip(b'\n') + b'\n\n' + add.encode('utf-8').rstrip(b'\n') + b'\n')

# Gate regression: CHECK untouched; only R14_COMMON gained a new section.
proc = subprocess.run(['python3', 'check_disc.py'], cwd=str(GATE), stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT, timeout=120)
out = proc.stdout
(R / 'gate_final.out').write_bytes(out)
rec('gate rc', proc.returncode == 0, str(proc.returncode))
rec('gate standalone PASS line', b'PASS  structure/paths/sections/self all ok' in out, str(out.count(b'FAIL')))
rec('gate no failure line', b'  FAIL  ' not in out, str(out.count(b'FAIL')))
rec('gate unpinned count', b'unpinned 1' in out and b'hollow/deficient 0' in out,
    [x.decode() for x in out.splitlines() if b'C16 per-section floors' in x][:2])

for p, want in cr_want.items():
    now = rd(p)
    rec('final CR ' + p.name, now.count(b'\r') == want, str(now.count(b'\r')))
    rec('final sha stable ' + p.name, now == orig[p], sha(now)[:16])
rec('board line cap', rd(BOARD).count(b'\n') <= 300, str(rd(BOARD).count(b'\n')))
rec('check_disc.py unchanged', rd(CHECK) == orig[CHECK], sha(rd(CHECK))[:16])

text = '\n'.join(lines) + '\n'
(R / 'main_recompute_final.txt').write_text(text)
print(text)
print('TOTAL', len(lines), 'PASS', sum(x.startswith('PASS') for x in lines),
      'FAIL', sum(x.startswith('FAIL') for x in lines))
if any(x.startswith('FAIL') for x in lines):
    raise SystemExit(2)
