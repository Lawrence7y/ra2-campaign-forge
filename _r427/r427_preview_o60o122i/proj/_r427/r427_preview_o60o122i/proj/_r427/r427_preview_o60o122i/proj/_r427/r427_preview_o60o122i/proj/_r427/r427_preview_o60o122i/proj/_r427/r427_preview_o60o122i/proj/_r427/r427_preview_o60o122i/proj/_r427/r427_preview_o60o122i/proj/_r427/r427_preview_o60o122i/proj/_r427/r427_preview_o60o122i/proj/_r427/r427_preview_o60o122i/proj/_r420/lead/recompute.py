#!/usr/bin/env python3
"""R420 lead independent recomputation after all guarded writes. Read-only."""
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
R14D = ROOT / 'lead/next_re_20261117_r14'
EXE = ROOT / 'ra2bench/gamemd.exe'
A = ROOT / '_r420/S420-R420-A/EVIDENCE.md'
B = ROOT / '_r420/S420-R420-B/EVIDENCE.md'
CHECK = R14D / 'check_disc.py'
RC = R14D / 'R14_COMMON.md'
DISC = R14D / 'DISC_RECHECK.tsv'
PTR = R14D / 'FACT_INDEX_CURRENT.md'
V657 = R14D / 'R17_R131_FACTINDEX_V657/FACT_INDEX.tsv'
LEDGER = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT / 'lead/LEAD_LOCK'
BOARD = R14D / 'STATUS_BOARD.md'
ARCHIVE = R14D / 'BOARD_ARCHIVE.md'
BASE = ROOT / 'R17_LEAD_BASELINE'

OK = FAIL = 0


def ck(name, cond, got=None):
    global OK, FAIL
    if cond:
        OK += 1
        print('PASS', name, '' if got is None else got)
    else:
        FAIL += 1
        print('FAIL', name, got)


def sha(data):
    return hashlib.sha256(data).hexdigest()


# ---------- EXE and section table ----------
raw = EXE.read_bytes()
ck('EXE_SHA', sha(raw) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(raw))
ck('EXE_SIZE', len(raw) == 4825360, len(raw))
pe = pefile.PE(str(EXE), fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode(errors='replace')
    secs[name] = (ib + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
ck('IMAGE_BASE', ib == 0x400000, hex(ib))
for n, v in {'.text': (0x401000, 0x3df38d, 0x1000, 0x3e0000),
             '.rdata': (0x7e1000, 0x30074, 0x3e1000, 0x31000)}.items():
    ck('SECTION_' + n, secs.get(n) == v, secs.get(n))


def off(va):
    for base, vs, po, rs in secs.values():
        if base <= va < base + vs and va - base < rs:
            return po + (va - base)
    raise KeyError(hex(va))


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True


def dis(va, size):
    o = off(va)
    return list(md.disasm(raw[o:o + size], va))


def ins(va):
    return next(i for i in dis(va, 16) if i.address == va)


# ---------- Card A independent checks ----------
for va, h, op in [
    (0x4019a6, 'c706b0167e00', 'dword ptr [esi], 0x7e16b0'),
    (0x4019ba, 'c70668167e00', 'dword ptr [esi], 0x7e1668'),
    (0x473a12, 'c706b0167e00', 'dword ptr [esi], 0x7e16b0'),
    (0x47a9e3, 'c70668167e00', 'dword ptr [esi], 0x7e1668'),
]:
    i = ins(va)
    got = (bytes(i.bytes).hex(), i.mnemonic, i.op_str.replace(' ', '').lower())
    ck('WRITE_%x' % va, got[0] == h and got[1] == 'mov' and got[2] == op.replace(' ', '').lower(), got)

w = dis(0x47aa30, 0x80)
first_ret = next(x.address for x in w if x.mnemonic == 'ret')
w = [x for x in w if x.address <= first_ret]
ck('47AA30_RET', first_ret == 0x47aa45, hex(first_ret))
ck('47AA30_ESI_FROM_ECX', any(x.address == 0x47aa31 and x.mnemonic == 'mov' and x.op_str == 'esi, ecx' for x in w), None)
ck('47AA30_NEW_WRITE', any(x.address == 0x47aa3c and bytes(x.bytes).hex() == 'c70668167e00' for x in w), None)
ck('47AA30_EAX_ESI', any(x.address == 0x47aa42 and x.mnemonic == 'mov' and x.op_str == 'eax, esi' for x in w), None)
call_sites = [0x4739f3, 0x473a33, 0x473a83, 0x473e93, 0x473f49, 0x765088, 0x76516b, 0x765239,
              0x765326, 0x765488, 0x76552b, 0x765587, 0x769567]
for cs in call_sites:
    i = ins(cs)
    target = cs + 5 + struct.unpack_from('<i', raw, off(cs) + 1)[0]
    ck('CALL47AA30_%x' % cs, bytes(i.bytes).hex().startswith('e8') and target == 0x47aa30, hex(target))
text = raw[off(0x401000):off(0x401000) + 0x3e0000]
for val, expected in [(0x7e16b0, 6), (0x7e1668, 7)]:
    pat = b'\xc7\x06' + struct.pack('<I', val)
    hits = []
    pos = 0
    while True:
        pos = text.find(pat, pos)
        if pos < 0:
            break
        hits.append(0x401000 + pos)
        pos += 1
    ck('DIRECT_WRITEPOINTS_%x' % val, len(hits) == expected, [hex(x) for x in hits])
for val in (0x7e16b1, 0x7e1669, 0x7e1000):
    ck('NEG_WRITEPOINT_%x' % val, text.find(b'\xc7\x06' + struct.pack('<I', val)) < 0, None)
a_txt = A.read_text()
for token in ('0x47aa42', 'eax, esi', '实际轮次', '耗时', 'OVERTIME'):
    ck('A_EVIDENCE_HAS_' + token[:18], token in a_txt, None)

# ---------- Card B and landed gate re-pin ----------
src = CHECK.read_bytes()
src_text = src.decode('utf-8')
ck('CHECK_POST_SHA', sha(src) == 'e65a85bf6953832ed9847373a28ce47466d0a475c53c9b7ae32b11c5d3f7f01d', sha(src))
ck('CHECK_POST_SIZE', len(src) == 83024, len(src))
ck('CHECK_CR0', src.count(b'\r') == 0, src.count(b'\r'))
m = re.search(r'^C16_FLOORS\s*=\s*\{(.*?)^\}', src_text, re.S | re.M)
assert m
d = {int(k): int(v) for k, v in re.findall(r'^\s*(\d+):\s*(\d+),', m.group(1), re.M)}
ck('C16_ENTRIES', len(d) == 694, len(d))
ck('C16_KEY_VALUES', (d.get(348), d.get(350), d.get(474), d.get(707)) == (13706, 12664, 1301, 1500),
   (d.get(348), d.get(350), d.get(474), d.get(707)))
norm = '\n'.join('%d:%d' % (k, d[k]) for k in sorted(d))
c16_sha = sha(norm.encode('utf-8'))
const_sha = re.search(r"^C16_FLOORS_SHA256\s*=\s*'([0-9a-f]+)'", src_text, re.M).group(1)
ck('C16_SHA_PIN', c16_sha == const_sha == '5e6bb5b87a392ebf7d1f42e980bd31bad6519824e16f771b78b76c6868b4fbbd',
   (c16_sha, const_sha))

rc = RC.read_bytes().decode('utf-8')
sections = []
cur = None
buf = []
for line in rc.split('\n'):
    mm = re.match(r'^##\s+2\.(\d+)\b', line)
    if mm:
        if cur is not None:
            sections.append((cur, len('\n'.join(buf).encode('utf-8'))))
        cur = int(mm.group(1))
        buf = [line]
    elif cur is not None:
        buf.append(line)
if cur is not None:
    sections.append((cur, len('\n'.join(buf).encode('utf-8'))))
seen = {}
for n, size in sections:
    seen.setdefault(n, []).append(size)
ck('R14_SECTION_COUNT', len(sections) == 695, len(sections))
ck('R14_DUP_474', seen.get(474) == [1301, 1302], seen.get(474))
ck('R14_707_FLOOR', seen.get(707) == [1500], seen.get(707))
ck('C16_COVERS_ALL_SECTIONS', set(seen).issubset(set(d)), (len(set(seen)), len(set(d))))
bad = [(n, min(sz), d[n]) for n, sz in seen.items() if min(sz) < d[n]]
ck('C16_NO_HOLLOW', bad == [], bad[:10])
ck('C16_474_MIN_POLICY', d[474] == min(seen[474]), (d[474], seen[474]))

b_txt = B.read_text()
for token in ('bfac7c2896484b0858e9a12cd46cbc901b0d4cd425db476c9faf7f77017b97cd',
              'NOT_READY', '474', '83008'):
    ck('B_EVIDENCE_HAS_' + token[:16], token in b_txt, None)

# ---------- Current gate after landing ----------
r = subprocess.run(['python3', CHECK.name], cwd=str(R14D), capture_output=True, text=True, timeout=180)
out = r.stdout + r.stderr
fails = [x for x in out.splitlines() if x.startswith('  FAIL')]
ck('GATE_ZERO_FAIL', r.returncode == 0 and fails == [], (r.returncode, fails[:5]))
for token in ('C16d floor-table pin: 5e6bb5b87a392ebf (OK)',
              'C16 per-section floors: 695 sections measured (pinned 694), hollow/deficient 0, missing 0, unpinned 0',
              'C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)',
              'C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)'):
    ck('GATE_NOTE_' + token[:18], token in out, None)
ck('GATE_AFTER_SAVED', (ROOT / '_r420/lead/gate_after.txt').exists(), None)

# ---------- Four-piece invariants and archive ----------
for p, expected_sha, expected_cr in [
    (RC, '6a8e0a3d1bcae7986f0a37c4a263418a82961d86baa94c22a64e94e1fba75538', 1081),
    (LEDGER, 'c98e9707429e5072c41ca457d3199335876a5637612beb8cf4fdabaaf28c5fd5', 337),
    (LOCK, '780992d50f950686013df1f7227ccf2e45c5d015c4b989937ac85f0420462447', 137),
    (BOARD, 'cab9d72c6420437c57f5c1c3bbb9f3af6722721d37ad2ddbafae723e910a97eb', 0),
    (ARCHIVE, '55386b4f1c33fa6720fc27f7bc2ad4027ae6f5fe90200a9cbed337987c6abb93', 2952),
]:
    data = p.read_bytes()
    ck('FILE_SHA_' + p.name, sha(data) == expected_sha, sha(data)[:16])
    ck('FILE_CR_' + p.name, data.count(b'\r') == expected_cr, data.count(b'\r'))
ck('BOARD_LINES', BOARD.read_bytes().count(b'\n') == 258, BOARD.read_bytes().count(b'\n'))
ck('BOARD_FIRST_ARCHIVED', BOARD.read_bytes().decode().startswith('## R373 '), None)
ck('BOARD_HAS_R420', '## R420（2026-12-06）' in BOARD.read_text(), None)
arch = ARCHIVE.read_text()
ck('ARCHIVE_HAS_R371_R372', '## R371 · 2026-12-06' in arch and '## R372 · 2026-12-06' in arch, None)
common_txt = RC.read_text()
led_txt = LEDGER.read_text()
lock_txt = LOCK.read_text()
ck('COMMON_2707', '## 2.707（2026-12-06 R420）' in common_txt, None)
ck('LEDGER_1754', '## §1754（2026-12-06 R420）' in led_txt, None)
ck('LOCK_420_HEAD', '## ABI · R17 第 420 轮（2026-12-06）· ' in lock_txt, None)
for name, txt, marker in (('COMMON', common_txt, '## 2.707'),
                          ('LEDGER', led_txt, '## §1754'),
                          ('LOCK', lock_txt, '## ABI · R17 第 420 轮')):
    ck('NO_BACKTICK_ADD_' + name, '`' not in txt.split(marker, 1)[1], None)

# ---------- Backups and unchanged business anchors ----------
baks = list(BASE.glob('20261206R420_*_x.bak'))
ck('BACKUPS_EXIST', len(baks) >= 7, len(baks))
for tag in ('R14', 'LED', 'LOCK', 'BOARD', 'ARCHIVE', 'GATE'):
    ck('BACKUP_TAG_' + tag, any(('_%s_' % tag) in p.name for p in baks), None)
ptr = PTR.read_text()
ck('PTR_V657', 'R17_R131_FACTINDEX_V657' in ptr and
   '54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef' in ptr, None)
ck('V657_SHA', sha(V657.read_bytes()) == '54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef', None)
ck('DISC_RECHECK_SHA16', sha(DISC.read_bytes())[:16] == '31bdf1642bd8d10e', sha(DISC.read_bytes())[:16])

# ---------- No orphan process ----------
r = subprocess.run(['pgrep', '-af', '(_r420_sim_check|sim_check|R420)'], capture_output=True, text=True)
own = [x for x in r.stdout.splitlines()
       if 'pgrep' not in x and 'claude -p' not in x and 'R17 逆向主会话' not in x]
ck('NO_ORPHAN', r.returncode in (0, 1) and own == [], own[:5])

print('SUMMARY', OK, 'PASS', FAIL, 'FAIL')
sys.exit(0 if FAIL == 0 else 1)
