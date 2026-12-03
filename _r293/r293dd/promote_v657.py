#!/usr/bin/env python3
# R293DD ledger promotion V656 -> V657 with full re-pins. One-shot script.
import hashlib, os, re, shutil
from pathlib import Path
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TIER = ROOT / 'lead/next_re_20261117_r14'
OLD_DIR = TIER / 'R17_R131_FACTINDEX_V656'
NEW_DIR = TIER / 'R17_R131_FACTINDEX_V657'
OLD_CUR = TIER / 'FACT_INDEX_CURRENT.md'
FLOORS_PY = ROOT / '_r160/facts_floors.py'
GATE_PY = ROOT / '_r161/gate_runner.py'
BAK = ROOT / 'R17_LEAD_BASELINE'

def sha(b): return hashlib.sha256(b).hexdigest()
def rb(p): return p.read_bytes()

# Baseline assertions before any modification.
old_tsv = OLD_DIR / 'FACT_INDEX.tsv'
raw_old = rb(old_tsv)
old_sha, old_len, old_lines = sha(raw_old), len(raw_old), len(raw_old.splitlines())
assert old_sha == '62fe21c2fde124e2f0cd5a039e5b72b0d3561d636f652af001324aeb203ccd1d'
assert old_len == 570696 and old_lines == 75
text = raw_old.decode('utf-8')
assert '\r' not in text
rows = text.splitlines()
assert len(rows) == 75
f01_i = next(i for i,r in enumerate(rows) if r.startswith('F01\t'))
f01 = rows[f01_i].split('\t')
assert len(f01) == 5 and f01[2] == '[已证]'

# Append R293DD evidence paths and limitations, bounded by positive controls.
add_evid = [
 '_r293/r293dd/EVIDENCE_R293DD.md', '_r293/r293dd/lead_recalc.py',
 '_r293/r293dd/lead_recalc.txt', '_r293/r293dd_cardA/cardA.py',
 '_r293/r293dd_cardA/cardA.txt', '_r293/r293dd_cardB/cardB.py',
 '_r293/r293dd_cardB/cardB.txt',
]
add_lim = (
 '**R293DD 静态边界**：六个 MultiplayerGameMode Initializer 派生 vptr 立即数 '
 '0x7eee80/8c/98/a4/b0/bc 在 insn.tsv 全语料各恰好 1 处 exact-immediate store，'
 '地址为 0x5d7e1c/0x5d7df0/0x5d7dc4/0x5d7d98/0x5d7d6c/0x5d7d45，'
 'PE 原始字节 c744242080ee7e00/c744241c8cee7e00/c744241898ee7e00/'
 'c7442414a4ee7e00/c7442410b0ee7e00/c7442410bcee7e00 逐字节相等；'
 '六处均落在单函数 ret 括号 (0x5d7cd6,0x5d7e49] 内。'
 '六个 slot1 类特异 callee 0x5c5ce0/0x5c1470/0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0 '
 'entry 至首个 ret 内派生 vt 立即数命中 0，写的是其他 vptr/配置字段。'
 '**语义边界**：mov [esp+off],imm 是静态栈槽 store，不是运行期对象 vptr 已安装证据；'
 '对象身份、allocator 返回地址与运行期 vptr 值留 win-main，不作动态断言。'
)
f01[3] = f01[3] + ';' + ';'.join(add_evid)
f01[4] = f01[4] + add_lim
rows[f01_i] = '\t'.join(f01)
new_text = '\n'.join(rows) + '\n'
new_raw = new_text.encode('utf-8')
assert len(f01[3].encode()) > 917 and len(f01[4].encode()) > 9758
assert '\r' not in new_text and len(new_raw) > old_len

# Exclusive backups with wx then atomic writes.
BAK.mkdir(exist_ok=True)
for p in (old_tsv, OLD_CUR, FLOORS_PY, GATE_PY):
    bp = BAK / ('R293DD_' + p.name + '.bak')
    with open(bp, 'xb') as f:
        f.write(rb(p))
    assert sha(rb(bp)) == sha(rb(p))

NEW_DIR.mkdir(exist_ok=False)
new_tsv = NEW_DIR / 'FACT_INDEX.tsv'
new_tsv.write_bytes(new_raw)
assert sha(rb(new_tsv)) == sha(new_raw)
assert len(rb(new_tsv).splitlines()) == 75

# Pointer file: edit only version directory, relative path, sha, bytes, declared round prefix.
cur_text = rb(OLD_CUR).decode('utf-8')
assert '\r' not in cur_text and 'R17_R131_FACTINDEX_V656' in cur_text
assert old_sha in cur_text and str(old_len) in cur_text
cur_new = cur_text.replace('R17_R131_FACTINDEX_V656', 'R17_R131_FACTINDEX_V657')
cur_new = cur_new.replace(old_sha, sha(new_raw))
cur_new = cur_new.replace('| 字节数 | 570696 |', '| 字节数 | %d |' % len(new_raw))
cur_new = cur_new.replace('| 声明轮次 | R293（V656（F01 追加 R293DC 组：',
                          '| 声明轮次 | R293（V657（F01 追加 R293DD 组：六个派生 vptr 静态 store 地址与字节、六个 callee 零命中、栈槽与对象 vptr 语义边界；历史：V656（F01 追加 R293DC 组：')
assert cur_new != cur_text and 'R17_R131_FACTINDEX_V657' in cur_new
OLD_CUR.write_bytes(cur_new.encode('utf-8'))

# facts_floors re-pins: EXPECT_CUR/CUR_SHA256/TOTAL_BYTES/FLOORS F01/EVID F01/EVIDB F01/ITEMS/UNIQ/MASTER.
f_text = rb(FLOORS_PY).decode('utf-8')
def anchor_replace(s, old, new):
    assert s.count(old) == 1, (old[:60], s.count(old))
    return s.replace(old, new)
f_new = anchor_replace(f_text,
    "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V656', 'FACT_INDEX.tsv')",
    "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V657', 'FACT_INDEX.tsv')")
f_new = anchor_replace(f_new, "CUR_SHA256 = '" + old_sha + "'", "CUR_SHA256 = '" + sha(new_raw) + "'")
f_new = anchor_replace(f_new, 'TOTAL_BYTES = 570696', 'TOTAL_BYTES = %d' % len(new_raw))
f_new = anchor_replace(f_new, "    'F01': (6847, 15247),", "    'F01': (6847, 15247),")
f_new = anchor_replace(f_new,
    "'_r293/r293dc_cardB/cardB.txt'],",
    "'_r293/r293dc_cardB/cardB.txt',\n" +
    "           '_r293/r293dd/EVIDENCE_R293DD.md', '_r293/r293dd/lead_recalc.py',\n" +
    "           '_r293/r293dd/lead_recalc.txt', '_r293/r293dd_cardA/cardA.py',\n" +
    "           '_r293/r293dd_cardA/cardA.txt', '_r293/r293dd_cardB/cardB.py',\n" +
    "           '_r293/r293dd_cardB/cardB.txt'],")
f_new = anchor_replace(f_new, "    'F01': 725,", "    'F01': %d," % len(f01[3].encode()))
# Compute D7 counts exactly as facts_floors does: only evidence paths listed in EVID.
ev_paths = set()
for line in f_new.splitlines():
    if line.strip().startswith("'F") and "': [" in line:
        pass
# derive from original EVID literal by exec in a controlled namespace
ns = {}
exec(compile(f_new.split('FLOORS =')[0], '<facts>', 'exec'), ns)
# simplest: parse the EVID block literal directly
m = re.search(r'EVID = (\{.*?\n\})', f_new, re.S)
EVID = eval(m.group(1))
all_ev = []
for paths in EVID.values(): all_ev.extend(paths)
items = len(all_ev); uniq = len(set(all_ev))
f_new = anchor_replace(f_new, 'ITEMS = 567', 'ITEMS = %d' % items)
f_new = anchor_replace(f_new, 'UNIQ = 457', 'UNIQ = %d' % uniq)
# Compute master exactly as facts_floors does after all other edits.
mn = {}
exec(compile(f_new.split('# ---- D0')[0], '<facts>', 'exec'), mn)
canon_g = mn['canon_g']; canon_f = mn['canon_f']; canon_e = mn['canon_e']; canon_eb = mn['canon_eb']; canon_l = mn['canon_l']
master = hashlib.sha256(('\n'.join([mn['CUR_SHA256'], str(mn['TOTAL_BYTES']),
    canon_g(mn['GRADES']), canon_f(mn['FLOORS']), canon_e(mn['EVID']),
    canon_eb(mn['EVIDB']), canon_l(mn['LOST']), mn['GATE']])).encode()).hexdigest()
f_new = anchor_replace(f_new,
    "MASTER_SHA256 = '24c79f02c606ae871ed9a4724a738704387d2d5e38a0e5ff28bf44145b7e1403'",
    "MASTER_SHA256 = '" + master + "'")
FLOORS_PY.write_text(f_new)

# gate_runner LEDGER pin
g_text = rb(GATE_PY).decode('utf-8')
g_new = anchor_replace(g_text, "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V656', 'FACT_INDEX.tsv')",
                       "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V657', 'FACT_INDEX.tsv')")
GATE_PY.write_text(g_new)

print('OLD_SHA', old_sha, old_len, old_lines)
print('NEW_SHA', sha(new_raw), len(new_raw), len(new_raw.splitlines()))
print('F01_STMT_BYTES', len(f01[1].encode()), 'EVID_BYTES', len(f01[3].encode()), 'LIM_BYTES', len(f01[4].encode()))
print('ITEMS', items, 'UNIQ', uniq, 'MASTER', master)
print('PROMOTION_R293DD_OK')
