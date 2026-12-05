from pathlib import Path
import hashlib, struct, re

root = Path('/home/t628/projects/ra2-campaign-forge')
tsv = root / '_r281_lead/insn.tsv'
pe = root / 'ra2bench/gamemd.exe'
data = pe.read_bytes()
print('R341 LEAD RECOMPUTE')
print('TSV_SHA', hashlib.sha256(tsv.read_bytes()).hexdigest())
print('PE_SHA', hashlib.sha256(data).hexdigest())

# corpus stats and exact per-global references
targets = [0xb781c8, 0xb781cc, 0xb781d0, 0xb781d4]
addr_col = {t: 0 for t in targets}
text_op = {t: 0 for t in targets}
raw_col = {t: 0 for t in targets}
rows = {t: [] for t in targets}
lines = bad = 0
with tsv.open('r', encoding='utf-8', errors='replace') as f:
    for ln, line in enumerate(f, 1):
        lines = ln
        p = line.rstrip('\n').split('\t')
        if len(p) < 3:
            bad += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            bad += 1
            continue
        raw = p[1].lower()
        txt = '\t'.join(p[2:]).lower()
        for t in targets:
            hx = '%x' % t
            if a == t:
                addr_col[t] += 1
            if re.search(r'(?<![0-9a-f])' + hx + r'(?![0-9a-f])', txt):
                text_op[t] += 1
            if re.search(r'(?<![0-9a-f])' + hx + r'(?![0-9a-f])', raw):
                raw_col[t] += 1
            if text_op[t] and rows[t] and rows[t][-1][0] == ln:
                continue
        for t in targets:
            hx = '%x' % t
            if re.search(r'(?<![0-9a-f])' + hx + r'(?![0-9a-f])', txt) or re.search(r'(?<![0-9a-f])' + hx + r'(?![0-9a-f])', raw):
                rows[t].append((ln, a, p[1], p[2] if len(p) > 2 else '', p[3] if len(p) > 3 else ''))

print('LINES', lines, 'BAD', bad)
for t in targets:
    print('GLOBAL', hex(t), 'ADDR', addr_col[t], 'TEXT', text_op[t], 'RAW', raw_col[t], 'ROWS', rows[t])

# PE byte scan (only one aligned occurrence each from the four writers)
for t in targets:
    offs = [m.start() for m in re.finditer(re.escape(struct.pack('<I', t)), data)]
    print('PE_LE32', hex(t), 'count', len(offs), 'offsets', [hex(x) for x in offs])

# exact bytes for the four writer instructions and CRT/HeapCreate anchors
anchors = {
    0x7cd83f: '8915d481b700',
    0x7cd84d: '890dd081b700',
    0x7cd858: '890dcc81b700',
    0x7cd861: 'a3c881b700',
    0x7cd835: 'ff1588127e00',
    0x7cd868: 'e8441e0000',
    0x7cf77f: '6840010000',
    0x7cf78c: 'ff1578127e00',
    0x7cf792: '85c0',
    0x7cf794: 'a3988bb700',
    0x7cf799: '7501',
    0x7cf79b: 'c3',
    0x7cf6d1: 'e8a9000000',
    0x401000: '5356578bf1ba00400000e8f16000008d',
}
def fo(va):
    return va - 0x400000
for va, want in anchors.items():
    got = data[fo(va):fo(va) + len(want) // 2].hex()
    print('BYTES', hex(va), got)
    assert got == want, (hex(va), got, want)

# direct-call recompute for reset entry, and control-edge into interval
direct = []
edges = []
with tsv.open('r', encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
            raw = bytes.fromhex(p[1])
        except ValueError:
            continue
        m = p[2].lower()
        if m == 'call' and len(raw) == 5 and raw[0] == 0xe8:
            rel = struct.unpack('<i', raw[1:])[0]
            if (a + 5 + rel) & 0xffffffff == 0x7cf77f:
                direct.append((hex(a), p[1].lower()))
        # branch targets from e8/e9/eb/7x/0f8x, all in interval
        if len(raw) >= 2 and (raw[0] in (0xe8, 0xe9, 0xeb) or (0x70 <= raw[0] <= 0x7f) or (raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f)):
            if raw[0] == 0x0f:
                rel = struct.unpack('<i', raw[2:6])[0]
                dest = (a + 6 + rel) & 0xffffffff
            elif raw[0] in (0xe8, 0xe9):
                rel = struct.unpack('<i', raw[1:5])[0]
                dest = (a + 5 + rel) & 0xffffffff
            else:
                rel = struct.unpack('<b', raw[1:2])[0]
                dest = (a + 2 + rel) & 0xffffffff
            if 0x7cf77f <= dest <= 0x7cf79b:
                edges.append((hex(a), hex(dest), p[1].lower(), m))
print('DIRECT_CALL_7CF77F', direct)
print('CONTROL_EDGES_INTO_INTERVAL', edges)

assert lines == 1392706 and bad == 0
for t in targets:
    assert addr_col[t] == 0 and text_op[t] == 1 and raw_col[t] == 0
    assert len(rows[t]) == 1 and rows[t][0][1] in (0x7cd83f, 0x7cd84d, 0x7cd858, 0x7cd861)
    assert rows[t][0][3] == 'mov'
for t in targets:
    offs = [m.start() for m in re.finditer(re.escape(struct.pack('<I', t)), data)]
    assert len(offs) == 1 and fo(0x7cd800) < offs[0] < fo(0x7cd900)
assert len(direct) == 1 and direct[0][0] == '0x7cf6d1'
assert len(edges) == 1 and edges[0][0] == '0x7cf6d1'
for t in [0x7cf77f, 0x7cf780, 0x7cf799, 0x7cf79c]:
    assert data.count(struct.pack('<I', t)) == 0
print('ALL_LEAD_ASSERTIONS_PASS')
