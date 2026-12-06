import hashlib, time
# Archive the two OLDEST round sections (R262, R263) from STATUS_BOARD.md into
# BOARD_ARCHIVE.md (board_lines 284 >= 260 threshold).
# Board order is REVERSE chronological: line1 = R272 (newest), oldest at the bottom
# before R271. Oldest two = R262 and R263, which sit between the R263-start and R264-start.
p_board = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
p_arch = 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
b = open(p_board, 'rb').read()
a = open(p_arch, 'rb').read()
print('board sha', hashlib.sha256(b).hexdigest())
assert b.count(b'\r') == 0, b.count(b'\r')
assert a.count(b'\r') == 2952, a.count(b'\r')
lines = b.split(b'\n')
idx = [i for i, l in enumerate(lines) if l.startswith(b'## R')]
print('sections:', [(i+1, lines[i][:10].decode('utf-8', 'replace')) for i in idx])
names = [lines[i][:10].decode('utf-8', 'replace') for i in idx]
assert names[0].startswith('## R272'), names[0]
# find R262 and R263 position
i262 = names.index('## R262（20'[:10]) if '## R262（20'[:10] in names else None
i262 = names.index('## R262（2') if '## R262（2' in names else i262
print('i262', i262, 'name', names[i262])
assert names[i262] == '## R262（20', names[i262]
assert names[i262+1] == '## R263（20', names[i262+1]
start = idx[i262]
end = idx[i262+2]          # start of R264
seg = b'\n'.join(lines[start:end])
print('archiving lines %d..%d (%d lines, %d bytes)' % (start+1, end, end-start, len(seg)))
keep = lines[:start] + lines[end:]
new_board = b'\n'.join(keep)
bak1 = 'R17_LEAD_BASELINE/STATUS_BOARD.md.before_r272_archive_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
bak2 = 'R17_LEAD_BASELINE/BOARD_ARCHIVE.md.before_r272_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
open(bak1, 'xb').write(b)
open(bak2, 'xb').write(a)
sep = b'' if a.endswith(b'\n') else b'\n'
new_arch = a + sep + seg.rstrip(b'\n') + b'\n'
open(p_board, 'wb').write(new_board)
open(p_arch, 'wb').write(new_arch)
nb = open(p_board, 'rb').read(); na = open(p_arch, 'rb').read()
print('board CR=%d lines=%d bytes=%d endsLF=%s' % (nb.count(b'\r'), nb.count(b'\n'), len(nb), nb.endswith(b'\n')))
print('arch  CR=%d lines=%d bytes=%d endsLF=%s' % (na.count(b'\r'), na.count(b'\n'), len(na), na.endswith(b'\n')))
assert nb.count(b'\r') == 0
assert na.count(b'\r') == 2952, na.count(b'\r')
assert nb.startswith(b'## R272')
print('OK board_lines=%d archive_CR=2952' % nb.count(b'\n'))
