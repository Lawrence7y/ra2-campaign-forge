from pathlib import Path
import hashlib
import re

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
rows = []
for line in (ROOT / '_r281_lead/insn.tsv').open():
    parts = line.rstrip('\n').split('\t')
    rows.append((int(parts[0], 16), bytes.fromhex(parts[1]),
                 parts[2], parts[3] if len(parts) > 3 else ''))
by_addr = {row[0]: i for i, row in enumerate(rows)}

checks = []


def check(name, ok, value=''):
    checks.append((name, bool(ok), value))


known = [0x48be97, 0x52cbfb, 0x52ccdb, 0x52cdf1, 0x52cf46,
         0x59820a, 0x5d67c7, 0x6c103c, 0x6c14bc, 0x6f4134, 0x7274e2]
literal_adjacent = []
window_recovered = []
for push in known:
    i = by_addr[push]
    nxt = rows[i + 1]
    if nxt[2] == 'push' and nxt[1][:1] == b'\x6a' and nxt[1][2:3] == b'\x58':
        pass
    if nxt[2] == 'call' and nxt[3].strip().lower() == '0x7c8e17':
        literal_adjacent.append(push)
    end = min(len(rows), i + 9)
    for j in range(i + 1, end):
        if rows[j][2] == 'call' and rows[j][3].strip().lower() == '0x7c8e17':
            window_recovered.append(push)
            break
        if rows[j][2].startswith('call') or rows[j][2] == 'ret':
            break
check('audit_claim5_known_recovered_11', len(window_recovered) == 11,
      len(window_recovered))
check('audit_claim5_literal_adjacent_10', len(literal_adjacent) == 10,
      sorted(set(known) - set(literal_adjacent)))
check('audit_claim5_exception_48be97', 0x48be97 not in literal_adjacent,
      hex(rows[by_addr[0x48be97] + 1][0]) + ' ' + rows[by_addr[0x48be97] + 1][2])

all_push58 = []
for row in rows:
    if row[2] == 'push' and row[1][:1] == b'\x6a' and row[1][1:2] == b'\x58':
        all_push58.append(row[0])
check('audit_claim5_total_push58_12', len(all_push58) == 12,
      [hex(a) for a in all_push58])

body = rows[by_addr[0x7c9442]:by_addr[0x7c946d] + 1]
rets = [row[0] for row in body if row[2] == 'ret']
call_targets = [(row[0], row[3].strip().lower())
                for row in body if row[2] == 'call']
check('audit_claim10_first_ret_7c946d',
      rets[0] == 0x7c946d and len(body) == 16,
      (hex(rets[0]), len(body)))
check('audit_claim10_7c946a_not_boundary',
      0x7c946a not in by_addr
      and by_addr[0x7c9469] + 1 == by_addr.get(0x7c946a, by_addr[0x7c9469] + 1),
      rows[by_addr[0x7c9469]][1].hex())
check('audit_claim10_wrapper_calls',
      (0x7c944d, '0x7c946e') in call_targets
      and (0x7c9461, '0x7d06e8') in call_targets, call_targets)

guard = rows[by_addr[0x7c9442]]
check('audit_claim14_guard_cmp_signed',
      guard[1][:4] == b'\x83\x7c\x24\x04'
      and '-0x20' in guard[3].strip().lower(),
      (guard[1].hex(), guard[3]))
jmp_addr = None
for row in body:
    if row[2] == 'ja' and row[3].strip().lower() == '0x7c946b':
        jmp_addr = row[0]
check('audit_claim14_ja_present', jmp_addr is not None,
      hex(jmp_addr) if jmp_addr else None)

segment = rows[by_addr[0x7c9442]:by_addr[0x7c946d] + 1]
text = '\n'.join('%08x %s %s %s' % (a, h.hex(), m, o)
                 for a, h, m, o in segment)
check('audit_claim14_conjunction_evidence',
      'call 0x7c946e' in text and 'call 0x7d06e8' in text
      and 'cmp eax' not in text.lower(), True)
for a, h, m, o in segment:
    if m == 'test' and o.strip().lower().replace(' ', '') == 'eax,eax':
        check('audit_claim14_test_eax_site', True, hex(a))
        break
else:
    check('audit_claim14_test_eax_site', False, 'none')

# Additional finding 1: exact adjacency for the 12 callers cited by cardB line 82.
line82 = (ROOT / '_r293/r293p/cardB/cardB.txt').read_text().splitlines()[81]
addrs = [int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]{6,8}', line82)]
call_addrs = sorted(set(addrs) & {row[0] for row in rows if row[2] == 'call'})
adj_count = 0
for ca in call_addrs:
    i = by_addr[ca]
    if rows[i - 1][2] == 'push' and rows[i - 1][1][:1] == b'\x6a' \
            and rows[i - 1][1][2:3] == b'\x58':
        adj_count += 1
check('audit_additional1_no_immediate_push58', adj_count == 0,
      (len(call_addrs), adj_count))

check('audit_additional4_ret_denominations',
      sum(1 for row in rows if row[2] == 'ret') == 31057
      and sum(1 for row in rows if row[2] == 'retf') == 25
      and sum(1 for row in rows if row[2] == 'call') == 94776
      and sum(1 for row in rows if row[2] == 'lcall') == 9,
      (sum(1 for row in rows if row[2] == 'ret'),
       sum(1 for row in rows if row[2] == 'retf'),
       sum(1 for row in rows if row[2] == 'call'),
       sum(1 for row in rows if row[2] == 'lcall')))

lines = [('PASS' if ok else 'FAIL') + ' ' + name + ' ' + str(value)
         for name, ok, value in checks]
passed = sum(ok for _, ok, _ in checks)
failed = len(checks) - passed
out = ROOT / '_r293/r293p/audit_recalc.txt'
out.write_text('\n'.join(lines)
               + '\n\nSUMMARY PASS=%d FAIL=%d TOTAL=%d\n'
               % (passed, failed, len(checks)))
print('\n'.join(lines))
print('SUMMARY PASS=%d FAIL=%d TOTAL=%d' % (passed, failed, len(checks)))
