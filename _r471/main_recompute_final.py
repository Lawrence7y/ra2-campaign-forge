#!/usr/bin/env python3
# R471 main-session rule-D independent recomputation and four-piece append.
import os, re, ast, struct, hashlib, subprocess, time
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge')
R = BASE / '_r471'
GATE = BASE / 'lead/next_re_20261117_r14'
BAK = BASE / 'R17_LEAD_BASELINE'
EXE = BASE / 'ra2bench/gamemd.exe'
COMMON = GATE / 'R14_COMMON.md'
LEDGER = BASE / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = BASE / 'lead/LEAD_LOCK'
BOARD = GATE / 'STATUS_BOARD.md'
ARCHIVE = GATE / 'BOARD_ARCHIVE.md'
CHECK = GATE / 'check_disc.py'
EXPECTED_CR = {'common': 1081, 'ledger': 337, 'lock': 137, 'board': 0, 'archive': 2952}
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TWELVE = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]

lines = []
def rec(name, cond, detail=''):
    lines.append('%s %s%s' % ('PASS' if cond else 'FAIL', name, (' ' + str(detail)) if detail else ''))
    return bool(cond)
def rd(p):
    return Path(p).read_bytes()
def sha(b):
    return hashlib.sha256(b).hexdigest()
def count_cr(b):
    return b.count(b'\r')
def atomic_write(path, data):
    tmp = str(path) + '.tmp_r471'
    with open(tmp, 'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)
    rec('readback ' + Path(path).name, rd(path) == data)
def backup(path, label):
    name = path.name + '.R471_20261207.' + label + '.wx.bak'
    dst = BAK / name
    with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), 'wb') as f:
        f.write(rd(path)); f.flush(); os.fsync(f.fileno())
    rec('backup ' + name, rd(dst) == rd(path), sha(rd(dst))[:16])

# --- file facts ---
b = rd(EXE)
rec('EXE sha', sha(b) == EXE_SHA, sha(b))
rec('EXE length', len(b) == 4825360, str(len(b)))
src = CHECK.read_text()
for name, key in [('C11_LANDABLE', 'C11_LANDABLE = {3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28}'),
                  ('C11B_PIN_GAP', 'C11B_PIN_GAP = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]'),
                  ('C16_UNPINNED_MAX', 'C16_UNPINNED_MAX = 2')]:
    rec('check_disc has ' + name, key in src)

# --- import proof, independently parsed (manual descriptor walk) ---
rec('cardA forensic sha', sha(rd(R / 'cardA_forensic.py')) == '70d9869c39a34ced90b5a7535f910d1f43e4c11c4f6b35a30d6a34b2f8adf45d', sha(rd(R / 'cardA_forensic.py'))[:16])
rec('cardA evidence sha', sha(rd(R / 'cardA_evidence.txt')) == '1817f4f27e9563e59cf843feb3b5a0410d506ca8e95153e37cfab5f7688b2f94', sha(rd(R / 'cardA_evidence.txt'))[:16])
rec('cardA summary sha', sha(rd(R / 'cardA_summary.md')) == '26db8bf58c55f52787c28ac2552a5f10d301953d6f535bae2dcd65ea82115a2f', sha(rd(R / 'cardA_summary.md'))[:16])
import pefile
pe = pefile.PE(data=b, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
         s.Name.rstrip(b'\0').decode('latin1')) for s in pe.sections]
def rva2off(rva):
    for va, vsize, rp, rs, _nm in secs:
        if va <= rva < va + max(vsize, rs):
            return rp + rva - va
    return None if rva >= pe.OPTIONAL_HEADER.SizeOfHeaders else rva
def cstr(off):
    e = b.find(b'\0', off)
    return b[off:e].decode('latin1')
impdir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
off = rva2off(impdir)
found = None
desc_i = 0
while True:
    oft, tds, fwd, name_rva, ft = struct.unpack_from('<IIIII', b, off)
    if (oft, tds, fwd, name_rva, ft) == (0, 0, 0, 0, 0):
        break
    dll = cstr(rva2off(name_rva))
    scan = oft or ft
    soff = rva2off(scan)
    ti = 0
    while True:
        val = struct.unpack_from('<I', b, soff + 4 * ti)[0]
        if val == 0:
            break
        iat_va = IB + ft + 4 * ti
        if iat_va == 0x7E12A4:
            nb_off = rva2off(val)
            nb = b[nb_off:nb_off + 2 + len(cstr(nb_off + 2)) + 1]
            found = dict(dll=dll, idx=ti, ft=ft, oft=scan, int_val=val,
                         hint=struct.unpack_from('<H', b, nb_off)[0],
                         api=cstr(nb_off + 2), nb=nb, desc=desc_i)
        ti += 1
    off += 20; desc_i += 1
rec('HeapReAlloc import name', found and found['api'] == 'HeapReAlloc', found and found['api'])
rec('HeapReAlloc import dll', found and found['dll'].lower() == 'kernel32.dll', found and found['dll'])
rec('HeapReAlloc import hint', found and found['hint'] == 0x1A2, found and hex(found['hint']))
rec('HeapReAlloc thunk idx', found and found['idx'] == 117, found and found['idx'])
rec('HeapReAlloc IAT arithmetic', found and IB + found['ft'] + 4 * found['idx'] == 0x7E12A4)
rec('HeapReAlloc INT bytes', found and found['nb'].hex() == 'a201486561705265416c6c6f6300', found and found['nb'].hex())

def scan(pat):
    out = []; st = 0
    while True:
        k = b.find(pat, st)
        if k < 0:
            return out
        out.append(k); st = k + 1
anchor = bytes.fromhex('ff15a4127e00')
hits = scan(anchor)
vas = [IB + o for o in hits]
rec('HeapReAlloc anchor count', len(hits) == 2, str(len(hits)))
rec('HeapReAlloc anchor VAs', vas == [0x7CFE44, 0x7D104D], ','.join(hex(x) for x in vas))
for o in hits:
    rec('anchor operand @%X' % (IB + o), int.from_bytes(b[o + 2:o + 6], 'little') == 0x7E12A4)
for label, hx in [('wrong+1', 'ff15a5127e00'), ('wrong+2', 'ff15a6127e00'),
                  ('last01', 'ff15a4127e01'), ('deadbeef', 'deadbeef')]:
    rec('negative ' + label, len(scan(bytes.fromhex(hx))) == 0, str(len(scan(bytes.fromhex(hx)))))
pos_vas = [IB + o for o in scan(bytes.fromhex('ff157c127e00'))]
rec('HeapFree positive count', len(pos_vas) == 4, str(len(pos_vas)))
rec('HeapFree positive set', pos_vas == [0x7C9428, 0x7CFAAC, 0x7CFEA9, 0x7D034F])

# M4: independent disassembly around two call sites, no full-text detail scan.
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
for va, want_entry, want_store in [(0x7CFE44, None, 0x7CFE55), (0x7D104D, 0x7D0F45, 0x7D1053)]:
    o = va - IB
    win = b[o - 0x80:o + 0x80]
    ins = list(md.disasm(win, IB + o - 0x80))
    ci = next(i for i, x in enumerate(ins) if x.address == va)
    rec('call decodes @%X' % va, ins[ci].mnemonic == 'call' and '0x7e12a4' in ins[ci].op_str,
        '%s %s' % (ins[ci].mnemonic, ins[ci].op_str))
    # backward prologue within 0x300 using raw bytes, not forward-from-window guess
    beg = max(0, o - 0x300)
    pro = [IB + k for k in range(beg, o) if b[k:k + 3] == bytes.fromhex('558bec')]
    nearest = pro[-1] if pro else None
    rec('nearest prologue @%X' % va, nearest == want_entry, hex(nearest) if nearest else 'NOT FOUND')
    # first post-call EAX-read write instruction
    store = None
    for x in ins[ci + 1:]:
        ops = x.operands
        if any(op.type == capstone.x86_const.X86_OP_REG and op.reg == capstone.x86_const.X86_REG_EAX
               and (op.access & capstone.CS_AC_READ) for op in ops):
            if any(op.access & capstone.CS_AC_WRITE for op in ops):
                store = x.address; break
    rec('first EAX store @%X' % va, store == want_store, hex(store) if store else 'none')
ret2 = [x.address for x in md.disasm(b[0x7D104D - IB:0x7D104D - IB + 0x80], 0x7D104D) if x.mnemonic == 'ret']
ret2 = [x for x in ret2 if x > 0x7D104D]
rec('ret after site2', bool(ret2) and ret2[0] == 0x7D107C, ','.join(hex(x) for x in ret2[:3]))
# disjoint EAX store domains: global memory vs register
ev = (R / 'cardA_evidence.txt').read_text(errors='replace')
rec('site1 store global', 'mov      dword ptr [0xb78b98], eax' in ev)
rec('site2 store edi', 'mov      edi, eax' in ev)
seg1 = ev[ev.index('SITE 0x7CFE44'):ev.index('SITE 0x7D104D')]
seg2 = ev[ev.index('SITE 0x7D104D'):ev.index('## A4')]
rec('site1 no prologue in evidence', 'NEAREST PROLOGUE within 0x300 (backward): NOT FOUND' in seg1)
rec('site2 prologue in evidence', '0x7D0F45(push ebp;mov ebp,esp)' in seg2)
rec('site1 shared heap handle', 'ff359c8bb700' in seg1 and 'push dword ptr [0xb78b9c]' in seg1)
rec('site2 shared heap handle', 'ff359c8bb700' in seg2 and 'push dword ptr [0xb78b9c]' in seg2)
# E8 xref independent lite scan: bounded target set, no detail, 64 KiB chunks.
targets = {0x7CFE44: 0, 0x7D104D: 0, 0x7D0F45: 0}
mdl = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
tstart = IB + 0x1000
tend = tstart + 0x3E0000
for base in range(tstart, tend, 0x10000):
    end = min(base + 0x10000, tend)
    for x in mdl.disasm_lite(b[base - IB:end - IB], base):
        if x[1] == 'call' and x[2].startswith('0x'):
            try:
                dst = int(x[2], 16)
            except ValueError:
                continue
            if dst in targets:
                targets[dst] += 1
for k, v in targets.items():
    rec('E8 xrefs %X' % k, v == 0, str(v))

# --- C11 current gate and indirect recomputation ---
gate_before = sha(b'')
res = subprocess.run(['python3', 'check_disc.py'], cwd=str(GATE), stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, timeout=120)
out = res.stdout.decode('utf-8', errors='replace')
rec('gate rc', res.returncode == 0, str(res.returncode))
rec('gate FAIL count', 'FAIL ' not in out and not re.search(r'^FAIL\s', out, re.M), str(out.count('FAIL  ')))
notes = [x for x in out.splitlines() if x.startswith('NOTE ')]
rec('gate C11b registry', any('gap(claims-none, can never FAIL)=12' in x for x in notes))
rec('gate C11 col7 census', any('ok=0 fail=0 frozen-unverifiable=12 claims-none=19' in x for x in notes))
rec('gate C18 structural', any('zero is STRUCTURAL' in x for x in notes))
rec('gate C16 floors pin', any('13b63059811ca193 (OK)' in x for x in notes))
rec('gate C16 unpinned', any('unpinned=1' in x for x in notes))
for n in TWELVE:
    rec('C11 id %d current no FAIL' % n, not re.search(r'^FAIL\s+C11 id %d\b' % n, out, re.M))
# AST-based independent derivation of the twelve ids and frozen overlap (no import/exec of gate).
tree = ast.parse(src)
consts = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        try:
            consts[node.targets[0].id] = ast.literal_eval(node.value)
        except Exception:
            pass
land = set(consts['C11_LANDABLE'])
gap = list(consts['C11B_PIN_GAP'])
rec('C11_LANDABLE AST', sorted(land) == TWELVE, str(sorted(land)))
rec('C11B_PIN_GAP AST', gap == TWELVE, str(gap))
# C11_FROZEN is built at runtime; independently derive from DISC_RECHECK rows with col7 starting 有.
rows = []
for line in (GATE / 'DISC_RECHECK.tsv').read_text(encoding='utf-8').splitlines():
    if not line or line.startswith('#'):
        continue
    parts = line.split('\t')
    if len(parts) == 7 and parts[0].strip().isdigit():
        rows.append(parts)
you = sorted(int(r[0]) for r in rows if r[6].strip().startswith('有'))
none = sorted(int(r[0]) for r in rows if r[6].strip().startswith('无'))
frozen_expected = [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]
rec('claims-有 set', you == frozen_expected, str(you))
rec('claims-无 count', len(none) == 19, str(len(none)))
rec('twelve all claims-none', all(n in none for n in TWELVE))
rec('frozen overlap empty', not (set(frozen_expected) & set(TWELVE)))
rec('C18 VACUOUS source', "C18_VACUOUS = {\n    'c17_checked': 0,        #" in src)
# Positive/negative control evidence recomputed from cardB evidence text, including R129 focused section.
bev = (R / 'cardB_evidence.txt').read_text(errors='replace')
lines_b = [x for x in bev.splitlines() if re.match(r'\s+id\s+\d+\s+\|', x)]
posA = sum(1 for x in lines_b if 'POS-A(selfdesc) FAIL=True' in x)
posB = sum(1 for x in lines_b if 'POS-B(cleared)  FAIL=True' in x)
neg = sum(1 for x in lines_b if 'NEG(current)    no-id-FAIL=True' in x)
rec('cardB POS-A count', posA == 12, str(posA))
rec('cardB POS-B count', posB == 12, str(posB))
rec('cardB NEG count', neg == 12, str(neg))
r129 = [x for x in bev.splitlines() if re.match(r'\s+id\s+\d+: FAIL\s+C11 id \d+.*\(R129\)', x)]
rec('cardB R129 focused count', len(r129) == 12, str(len(r129)))
for n in TWELVE:
    rec('R129 id %d focused' % n, any(re.match(r'\s+id\s+%d: FAIL\s+C11 id %d\b' % (n, n), x) for x in r129))
# R128 probe is independently evidenced by cardB in-memory interception; the two
# subprocess gate runs above are rechecked from the captured evidence text.
rec("cardB in-memory gate probe noted", "IN-MEMORY POSITIVE / NEGATIVE CONTROLS" in bev)

# --- four-piece append, with CR/LF discipline ---
def assert_crlf(name, data, want):
    got = count_cr(data)
    rec('pre-write CR ' + name, got == want, '%d/%d' % (got, want))

common_pre = rd(COMMON); ledger_pre = rd(LEDGER); lock_pre = rd(LOCK)
board_pre = rd(BOARD); archive_pre = rd(ARCHIVE)
for nm, dat, want in [('COMMON', common_pre, 1081), ('LEDGER', ledger_pre, 337),
                      ('LOCK', lock_pre, 137), ('BOARD', board_pre, 0), ('ARCHIVE', archive_pre, 2952)]:
    assert_crlf(nm, dat, want)
rec('board pre lines', len(board_pre.splitlines()) == 262, str(len(board_pre.splitlines())))
if len(board_pre.splitlines()) >= 260:
    # archive earliest two complete sections by headers; board currently contains three duplicate R470 sections.
    txt = board_pre.decode('utf-8')
    heads = [(m.start(), m.group(0)) for m in re.finditer(r'(?m)^## ', txt)]
    if len(heads) >= 3:
        cut = heads[2][0]
        moved = txt[:cut]
        remain = txt[cut:]
        backup(ARCHIVE, 'pre471')
        backup(BOARD, 'pre471_archive')
        # keep BOARD_ARCHIVE CR unchanged: append LF-only text to an LF-only file
        atomic_write(ARCHIVE, archive_pre + moved.encode('utf-8'))
        atomic_write(BOARD, remain.encode('utf-8'))
        rec('archive CR after move', count_cr(rd(ARCHIVE)) == 2952, str(count_cr(rd(ARCHIVE))))
        rec('board CR after move', count_cr(rd(BOARD)) == 0, str(count_cr(rd(BOARD))))
    else:
        rec('board archive sections available', False, str(len(heads)))
else:
    rec('board archive skipped', True)

common_add = (
'\n## 2.759 R17 第 471 轮静态与证据闭环补记\n'
'- 静态主攻：0x7E12A4=KERNEL32.dll!HeapReAlloc，手工导入描述符证明 desc=1/thunk idx=117/hint=0x1A2，INT 名称字节 a201486561705265416c6c6f6300，IAT 算术 0x400000+0x3E10D0+4*117。裸锚 ff15a4127e00 全镜像 2 处：0x7CFE44、0x7D104D；错锚、末字节与 deadbeef 反控 0，HeapFree 正控 4 处。\n'
'- 0x7CFE44 在 0x300 内无 prologue，EAX 回写全局 [0xB78B98]；0x7D104D 最近 prologue 0x7D0F45，EAX 回写 EDI 并于 0x7D107C ret。两处共享 hMem 全局 [0xB78B9C] 仅是 stdcall 入参，输出域互不相交，判 H2；E8 交叉引用三目标均 0。运行期三参、返回指针与句柄值静态不可判定。\n'
'- 门禁次优先：C11 十二 claims-none id [3,4,11,12,13,14,15,17,22,26,27,28] 现态均不 FAIL；C11_FROZEN 与其无交集，C11_LANDABLE/C11B_PIN_GAP 是漂移哨兵非跳过表。R128 自述行内存正控 12/12 真 FAIL，R129 清空产物证据 12/12 真 FAIL；R137 五 FAIL 叙述过期。摘帽需同步重钉 C11B_PIN_GAP、C18_VACUOUS 与必要 C17 pin。\n'
'- 任务 2555/2556 HY4-free 请80/权威16轮、40轮，均 succeeded/OVERTIME 否；主会话规则 D 独立复算落 _r471/main_recompute_final.txt。未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未启动 gamemd.exe、未整段 detail、无孤儿。\n'
).encode('utf-8')
ledger_add = (
'\n## §1805 R17 第 471 轮台账补记\n'
'- 静态：0x7E12A4=KERNEL32.dll!HeapReAlloc，裸锚 2 处 0x7CFE44/0x7D104D；全局写回 vs EDI 写回判 H2，E8 交叉引用 0，运行期参数不可判定。导入名称表 hint=0x1A2，thunk idx=117。\n'
'- 门禁：C11 十二 claims-none id 现态零 FAIL、R128/R129 正反控 12/12 可真 FAIL，R137 五 FAIL 过期；未改门禁常量，门禁 rc=0。C16 unpinned=1 仍在 MAX=2 内。\n'
'- 产物：_r471/cardA_summary.md、cardA_evidence.txt、cardA_forensic.py、cardB_summary.md、cardB_evidence.txt、main_recompute_final.py/txt。\n'
).encode('utf-8')
lock_add = (
'\n## ADH · R17 第 471 轮（2026-12-07）· HeapReAlloc 两调用点 H2 与 C11 十二免检现态裁定\n'
'- 任务 2555 HY4-free 请80/权威16轮、2556 请80/权威40轮，均 succeeded/OVERTIME 否；分别交付 _r471/cardA_* 与 cardB_*。\n'
'- 静态：0x7E12A4=HeapReAlloc，裸锚 0x7CFE44/0x7D104D 两处；site1 EAX→[0xB78B98]，site2 EAX→EDI，判 H2；E8 xref 0，运行期不可判定。\n'
'- 门禁：C11 十二 claims-none id 现态零 FAIL，R128/R129 正反控 12/12 真 FAIL；R137 五 FAIL 过期；H1 否证、H2 支持、H3 仅为历史叙述订正。摘帽需同步重钉多常量，未改。\n'
'- 主会话规则 D 复算落 _r471/main_recompute_final.txt；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未动态、无孤儿。\n'
).encode('utf-8')
board_add = (
'\n## R17 第 471 轮（2026-12-07）\n'
'- 静态主攻：0x7E12A4 HeapReAlloc 裸锚 2 处，0x7CFE44 EAX→全局 [0xB78B98]、0x7D104D EAX→EDI，判 H2；E8 交叉引用 0。\n'
'- 门禁次优先：C11 十二 claims-none id 现态零 FAIL，R128/R129 正反控 12/12 可真 FAIL，R137 五 FAIL 过期；未改门禁常量。\n'
'- 任务 2555/2556 HY4-free 请80/权威16/40轮，无 OVERTIME；主会话规则 D 复算；四件套 wx 备份+sha/CR 断言；未动态、无孤儿。\n'
).encode('utf-8')
for p, add, label in [(COMMON, common_add, 'common'), (LEDGER, ledger_add, 'ledger'),
                      (LOCK, lock_add, 'lock'), (BOARD, board_add, 'board')]:
    backup(p, label)
    old = rd(p)
    atomic_write(p, old + add)
pre_cr = {'COMMON': 1081, 'LEDGER': 337, 'LOCK': 137, 'BOARD': 0}
for nm, p, want in [('COMMON', COMMON, 1081), ('LEDGER', LEDGER, 337),
                    ('LOCK', LOCK, 137), ('BOARD', BOARD, 0)]:
    rec('post CR ' + nm, count_cr(rd(p)) == want, str(count_cr(rd(p))))
rec('board final lines <=300', len(rd(BOARD).splitlines()) <= 300, str(len(rd(BOARD).splitlines())))
rec('lock header exact', b'## ADH \xb7 R17 \xe7\xac\xac 471 \xe8\xbd\xae' in rd(LOCK))
rec('common section 2.759', b'## 2.759 ' in rd(COMMON))
rec('ledger section 1805', b'## \xc2\xa71805 ' in rd(LEDGER))
# final gate after four-piece append
res2 = subprocess.run(['python3', 'check_disc.py'], cwd=str(GATE), stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT, timeout=120)
out2 = res2.stdout.decode('utf-8', errors='replace')
rec('post gate rc', res2.returncode == 0, str(res2.returncode))
rec('post gate FAIL lines', not re.search(r'^FAIL\s', out2, re.M))
rec('post gate unpinned 1', any('unpinned=1' in x for x in out2.splitlines() if x.startswith('NOTE ')))

summary = '\n'.join(lines) + '\n'
(R / 'main_recompute_final.txt').write_text(summary, encoding='utf-8')
print(summary, end='')
print('PASS total', sum(1 for x in lines if x.startswith('PASS')), '/', len(lines))
