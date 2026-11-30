import hashlib, time
p_board = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
p_arch  = 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
b = open(p_board, 'rb').read()
a = open(p_arch, 'rb').read()
print('board sha', hashlib.sha256(b).hexdigest())
print('board lines', b.count(b'\n'))
assert b.count(b'\r') == 0
assert a.count(b'\r') == 2952, a.count(b'\r')
lines = b.split(b'\n')
idx = [i for i, l in enumerate(lines) if l.startswith(b'## R')]
names = [lines[i][:7].decode('ascii', 'replace') for i in idx]
print('sections:', [(i+1, n) for i, n in zip(idx, names)])
assert names[0]=='## R273', names[0]
i264 = names.index('## R264')
assert names[i264] == '## R264', names[i264]
assert names[i264+1] == '## R265', names[i264+1]
start, end = idx[i264], idx[i264+2]
seg = b'\n'.join(lines[start:end])
print('archiving lines %d..%d (%d lines, %d bytes)' % (start+1, end, end-start, len(seg)))
keep = lines[:start] + lines[end:]
new_board = b'\n'.join(keep)
bak1 = 'R17_LEAD_BASELINE/STATUS_BOARD.md.before_r273_archive_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
bak2 = 'R17_LEAD_BASELINE/BOARD_ARCHIVE.md.before_r273_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak1, 'xb') as f: f.write(b)
with open(bak2, 'xb') as f: f.write(a)
sep = b'' if a.endswith(b'\n') else b'\n'
new_arch = a + sep + seg.rstrip(b'\n') + b'\n'
open(p_board, 'wb').write(new_board)
open(p_arch, 'wb').write(new_arch)
nb = open(p_board, 'rb').read(); na = open(p_arch, 'rb').read()
print('board CR=%d lines=%d bytes=%d starts=%r' % (nb.count(b'\r'), nb.count(b'\n'), len(nb), nb[:9]))
print('arch  CR=%d lines=%d bytes=%d' % (na.count(b'\r'), na.count(b'\n'), len(na)))
assert nb.count(b'\r') == 0
assert na.count(b'\r') == 2952, na.count(b'\r')
assert nb.startswith(b'## R273')
print('OK board_lines=%d archive_CR=2952' % nb.count(b'\n'))
