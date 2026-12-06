import os, hashlib, re, io, sys, shutil, csv

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
SRC = TIER + '/R17_R131_FACTINDEX_V647/FACT_INDEX.tsv'
NEWDIR = 'R17_R131_FACTINDEX_V648'
DSTDIR = TIER + '/' + NEWDIR
DST = DSTDIR + '/FACT_INDEX.tsv'
FF = ROOT + '/_r160/facts_floors.py'
GR = ROOT + '/_r161/gate_runner.py'
PT = TIER + '/FACT_INDEX_CURRENT.md'
BAK = ROOT + '/R17_LEAD_BASELINE'
TS = '20261202T071500'

def sha(b): return hashlib.sha256(b).hexdigest()
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

# ---- 0. 清掉上一版内容有缺的 V648 目录（只删自己刚建的）----
if os.path.isdir(DSTDIR):
    assert os.listdir(DSTDIR) == ['FACT_INDEX.tsv'], os.listdir(DSTDIR)
    os.remove(DST); os.rmdir(DSTDIR)
    print('removed incomplete V648 draft (1 file)')
assert not os.path.exists(DSTDIR)

raw = open(SRC, 'rb').read()
ck('S0 V647 sha 5625a249', sha(raw).startswith('5625a249'), sha(raw)[:16])
ck('S0b bytes 539091', len(raw) == 539091, len(raw))
ck('S0c CR=0', raw.count(b'\r') == 0)

OLD_ATTR = ('按所属函数首条 RTTI 立即数写归属，+0x1ec 跨 5 个名字'
            '（DynamicVectorClass@PAVTagClass / ObjectTypeClass / XSurface / TypeList@PBVVoxelAnimTypeClass / 不可归属）'
            '⇒ 该偏移是**多类复用**，不能按 HouseClass 单类定名。')
NEW_ATTR = ('该偏移是**多类复用**，不能按 HouseClass 单类定名 —— 判据改用**宽度冲突**：HouseClass 侧 0x4f56e5 '
            '`88 9d ec 01 00 00` 与 0x68ad0c `c6 82 ec 01 00 00 01` 都是 byte 写，而 0x5f7134 `89 9d ec 01 00 00`、'
            '0x6112ec `89 83 ec 01 00 00`、0x665916 `89 ae ec 01 00 00`、0x669805 `89 86 ec 01 00 00`、'
            '0x6f2cd5 `89 86 ec 01 00 00` 都是 dword 写；另有部分写点后紧跟 `call dword ptr [reg+0x1ec]`（该形态 60 处）。'
            '**订正（R290 审计 #1070 采纳）**：初稿用「所属函数首条 RTTI 立即数写」判类名，该判据可证伪地误判 —— '
            '0x4f54a0 前 200 条内首条 RTTI 立即数写是 0x4f54cf 的 0x7ea5a4（DynamicVectorClass@PAVTagClass，属成员子对象），'
            '而本函数真正的类 vptr 是 0x4f5dcc 的 0x7ea8a0（.?AVHouseClass@@，且 0x4f56e5..0x4f5dcc 之间无 ret）'
            '⇒ 0x4f56e5 应归属 HouseClass。该判据已废弃。')

OLD_WR = ('全语料 4 处且无其它写入形态 —— 0x52d9de `89 1d 4c 3d a8 00`（ebx，前 0x52d9c4 `33 db`）、'
          '0x685231 同形（前 0x68522f `33 db`）为每局重置清零；')
NEW_WR = ('直接 mov 写 4 处 —— 0x52d9de `89 1d 4c 3d a8 00`（ebx，前 0x52d9c4 `33 db`）、'
          '0x685231 同形（前 0x68522f `33 db`）为每局重置清零；')
ck('S1 定位句 1', raw.count(OLD_ATTR.encode()) == 1)
ck('S2 定位句 2', raw.count(OLD_WR.encode()) == 1)
newb = raw.replace(OLD_ATTR.encode(), NEW_ATTR.encode()).replace(OLD_WR.encode(), NEW_WR.encode())

MARK = '(9) **复算与交叉工具链**'
ck('S3 存在 (9) 段锚点', newb.count(MARK.encode()) == 1, newb.count(MARK.encode()))
ADD2 = ('(10) **跨家族审计 #1070 与两条订正（本轮采纳）**：审计判 P4 PARTIAL —— 4 个直接 mov 写站点无误，'
        '但**还有一条间接写路径**：0x67fa04 `push 0xa83d4c` + 0x67fa09 `push 0xb0c110` + 0x67fa0e `call 0x6cf240`，'
        '被调方 0x6cf242 `mov edi,[esp+0x10]` 取该指针、0x6cf2a8 `c7 07 00 00 00 00` 经 edi 写 0 ⇒ **写站点实为 5 条**；'
        '原写「全语料 4 处且无其它写入形态」不成立，已改口径为「直接 mov 写 4 处 + 间接写 1 处」。'
        '另 0x67f802 与 0x67f9f3 亦 push 该地址（交给 `call dword ptr [ecx+0xc]` 的虚调用、0x67f9f9），属地址外传点、非本层写。'
        '审计判 P6 PARTIAL —— 计数 13/5/8 与 byte 宽度全部 CONFIRMED、多类复用结论成立，但「所属函数首条 RTTI 立即数写」判据 REFUTED，'
        '本轮换判据并订正 HouseClass 侧归属（见 (8)）。'
        '审计另指 0x6877f9 / 0x6878ab 上界检查用 `jg` 而非 `jge`，存在 +1 越界读的口径风险；复算判**不可触发** —— '
        '0x50c170 只能返回 0..Count−1 或 −1，且 −1 已在 0x6877f1 / 0x6878a3 被 je 拦走，故 idx==Count 不可达。'
        '审计 P1/P2/P3/P5/P7 判 CONFIRMED，另指出 0xa8b238 的「0 处 ==0 比较」口径应放宽（存在 16 处与 ebx / 16 处与 ebp 等寄存器 RHS 的比较，'
        '其中部分寄存器在比较点为必然 0），已如实登记为口径风险而不改写数字。复算 `_r290/m05_audit_recalc.py` 15 项 PASS / FAIL 0。')
newb = newb.replace(MARK.encode(), ADD2.encode() + MARK.encode())

ck('S4 CR=0', newb.count(b'\r') == 0)
ck('S5 字节增加', len(newb) > len(raw), (len(raw), len(newb)))
rows = list(csv.reader(io.StringIO(newb.decode('utf8')), delimiter='\t'))
ck('S6 63 行 5 列', len(rows) == 63 and all(len(r) == 5 for r in rows))

os.makedirs(DSTDIR)
ck('S7 目标不存在（独占）', not os.path.exists(DST))
with open(DST, 'xb') as f:
    f.write(newb)
chk = open(DST, 'rb').read()
NEWSHA = sha(chk); NEWLEN = len(chk); NEWLINES = chk.count(b'\n')
print('V648: %d bytes sha %s lines %d' % (NEWLEN, NEWSHA, NEWLINES))

rows_old = list(csv.reader(io.StringIO(raw.decode('utf8')), delimiter='\t'))
rows2 = list(csv.reader(io.StringIO(chk.decode('utf8')), delimiter='\t'))
i0 = [r[0] for r in rows_old].index('F60'); i1 = [r[0] for r in rows2].index('F60')
ck('S8 F60 stmt 前缀不变（只增不删）', rows2[i1][1].startswith(rows_old[i0][1][:600]),
   (len(rows_old[i0][1]), len(rows2[i1][1])))
ck('S9 F60 stmt 变长', len(rows2[i1][1]) > len(rows_old[i0][1]))
ck('S10 F60 grade 不变', rows2[i1][2] == rows_old[i0][2], rows2[i1][2])
ck('S11 除 F60 外逐单元格不变', all(rows_old[i] == rows2[i] for i in range(63) if rows_old[i][0] != 'F60'))

# ---- re-pin ----
for p in (FF, GR, PT):
    d = open(p, 'rb').read()
    bak = os.path.join(BAK, os.path.basename(p) + '.r290fact5_' + TS + '.bak')
    with open(bak, 'xb') as f:
        f.write(d)
    print('BAK %s %d sha %s' % (bak, len(d), sha(d)[:16]))

s = open(FF, encoding='utf8').read()
s = re.sub(r"'R17_R131_FACTINDEX_V6\d+'", "'%s'" % NEWDIR, s, count=1)
m = re.search(r"^CUR_SHA256 = '([0-9a-f]{64})'", s, re.M)
s = s.replace(m.group(1), NEWSHA)
m = re.search(r"^TOTAL_BYTES = (\d+)", s, re.M)
s = s.replace('TOTAL_BYTES = %s' % m.group(1), 'TOTAL_BYTES = %d' % NEWLEN)
head, sep, tail = s.partition("print('--- facts_floors.py (R160 v2) ---')")
g = {'__file__': FF, '__name__': 'ff_consts'}
exec(compile(head, FF, 'exec'), g)
_master = hashlib.sha256(('\n'.join([
    NEWSHA, str(NEWLEN), g['canon_g'](g['GRADES']), g['canon_f'](g['FLOORS']),
    g['canon_e'](g['EVID']), g['canon_eb'](g['EVIDB']), g['canon_l'](g['LOST']),
    str(g['ITEMS']), str(g['UNIQ']), str(g['LOST_ITEMS']), str(g['LOST_UNIQ'])])).encode()).hexdigest()
m = re.search(r"^MASTER_SHA256 = '([0-9a-f]{64})'", s, re.M)
s = s.replace(m.group(1), _master)
open(FF, 'wb').write(s.encode('utf8'))
print('facts_floors sha', sha(open(FF, 'rb').read())[:16])

s = open(GR, encoding='utf8').read()
s2 = re.sub(r"'R17_R131_FACTINDEX_V6\d+'", "'%s'" % NEWDIR, s)
assert s2 != s or "'%s'" % NEWDIR in s
open(GR, 'wb').write(s2.encode('utf8'))
print('gate_runner sha', sha(open(GR, 'rb').read())[:16])

s = open(PT, encoding='utf8').read()
s = re.sub(r'\| 版本目录 \| R17_R131_FACTINDEX_V6\d+ \|', '| 版本目录 | %s |' % NEWDIR, s)
s = re.sub(r'\| 相对路径 \| lead/next_re_20261117_r14/R17_R131_FACTINDEX_V6\d+/FACT_INDEX\.tsv \|',
           '| 相对路径 | lead/next_re_20261117_r14/%s/FACT_INDEX.tsv |' % NEWDIR, s)
s = re.sub(r'\| 字节数 \| \d+ \|', '| 字节数 | %d |' % NEWLEN, s)
s = re.sub(r'\| 行数 \| \d+（', '| 行数 | %d（' % NEWLINES, s)
s = re.sub(r'\| sha256 \| [0-9a-f]{64} \|', '| sha256 | %s |' % NEWSHA, s)
open(PT, 'wb').write(s.encode('utf8'))
print('pointer sha', sha(open(PT, 'rb').read())[:16])
for line in open(PT, encoding='utf8'):
    if line.startswith(('| 版本目录', '| 相对路径', '| sha256', '| 字节数', '| 行数')):
        print('   ', line.strip()[:110])

if fails:
    print('FAILS', fails); sys.exit(1)
print('[OK] V648 pinned sha %s' % NEWSHA)
