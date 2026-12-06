"""R230 m1: 0x7d10c2 (LCMapString 桥) + 0x7cc1d4 SEH + 0x7ca650 定体 + IAT 定名 + 0xb782cc 状态机。
只读静态。批量只用 disasm_lite；命令带 timeout。"""
import sys, struct, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L
import pefile

n_ok = n_bad = 0
FAILS = []
def ck(name, cond, detail=''):
    global n_ok, n_bad
    if cond:
        n_ok += 1; print('PASS %-56s %s' % (name, detail))
    else:
        n_bad += 1; FAILS.append(name); print('FAIL %-56s %s' % (name, detail))

# ---------- IAT 定名（IAT dword 是 RVA，R227 已定） ----------
pe = pefile.PE(L.PE_PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat = {}
IB = L.IMAGEBASE
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode()
    for imp in entry.imports:
        if imp.name:
            iat[imp.address] = (dll, imp.name.decode(), imp.ordinal)
        else:
            iat[imp.address] = (dll, '#ord', imp.ordinal)
print('== IAT 解析条数 =', len(iat))
for slot in (0x7e11c4, 0x7e124c, 0x7e12a8, 0x7e12b0, 0x7e11c8, 0x7e11cc, 0x7e11e8, 0x7e11ec, 0x7e11f4, 0x7e1310, 0x7e1314, 0x7e131c, 0x7e1320):
    print('IAT %08x -> %s' % (slot, iat.get(slot)))
ck('I1 0x7e11c4 = WideCharToMultiByte',
   iat.get(0x7e11c4) is not None and 'WideCharToMultiByte' in iat[0x7e11c4][1], str(iat.get(0x7e11c4)))
ck('I2 0x7e124c 名字含 MultiByteToWideChar 或 WideCharToMultiByte(与 I1 不同)',
   iat.get(0x7e124c) is not None and iat[0x7e124c][1] != iat.get(0x7e11c4, (0,'',0))[1], str(iat.get(0x7e124c)))
ck('I3 0x7e12a8 = LCMapStringW', iat.get(0x7e12a8) is not None and 'LCMapStringW' == iat[0x7e12a8][1])
ck('I4 0x7e12b0 = LCMapStringA', iat.get(0x7e12b0) is not None and 'LCMapStringA' == iat[0x7e12b0][1])

# ---------- 0x7d10c2 全函数 ----------
entry = 0x7d10c2
lo, hi, n, ins = L.extent(entry, 600)
print('\n== 0x7d10c2 CFG %d 条, 入口 %08x, 末条 %08x ==' % (n, lo, ins[-1][0]))
targets = {}
for i in ins:
    a, sz, mn, op = i
    t = L._tgt(op)
    if t is not None and mn in L.JCC | {'jmp', 'call'}:
        targets.setdefault(t, []).append(a)
for i in ins:
    a, sz, mn, op = i
    mark = ''
    if a == entry: mark = 'ENTRY'
    if a in targets: mark = 'L_%08x <%s>' % (a, ','.join('%08x' % x for x in targets[a]))
    called = ''
    if mn == 'call':
        t = L._tgt(op)
        if t is None:
            t2 = op
            called = '   ; IAT ' + str(iat.get(int(op.split('[')[-1].rstrip(']'), 16)) if '[' in op else '')
    print('%-46s %s %s' % (L.fmt(i), mark, called))
ck('C1 0x7d10c2 CFG 恰 177 条', n == 177, 'n=%d' % n)
ck('C2 唯一 ret 0x7d1263(c3) 且末条为 jmp 0x7d1252',
   [a for a, sz, mn, op in ins if mn.startswith('ret')] == [0x7d1263] and ins[-1][0] == 0x7d12e1 and ins[-1][2] == 'jmp')

# ---------- 0x7cc1d4 SEH handler ----------
for f in (0x7cc1d4, 0x7ca650, 0x7cd917, 0x7c9430, 0x7c93e8):
    e = L.extent(f, 600)
    print('\n== %08x CFG %d 条 ==' % (f, e[2]))
    for i in e[3]:
        print('   ' + L.fmt(i))
    print('   rets:', ['%08x' % a for a, sz, mn, op in e[3] if mn.startswith('ret')])
