#!/usr/bin/env python3
"""R334 lead verification of auditor's two new claims. Streaming, bounded memory."""
import hashlib
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PEP = ROOT + '/ra2bench/gamemd.exe'
AUDIT = ROOT + '/_r334/audit/AUDIT.md'

CHECKS = []
def chk(name, actual, expected, extra=''):
    ok = actual == expected
    CHECKS.append(ok)
    print(('PASS' if ok else 'FAIL'), name, 'actual=', repr(actual), 'expected=', repr(expected), extra)

# --- streaming pass: capture exactly the needed rows ---
wanted = {}
body_wrap = []
body_b1 = []
for line in open(TSV, 'r', encoding='ascii', errors='replace'):
    p = line.rstrip('\r\n').split('\t')
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    row = (a, p[1], p[2].lower(), p[3].lower())
    if a in (0x7cf6c2, 0x7cf6c8, 0x7cf6ca, 0x7cf77f, 0x7cf784, 0x7cf786, 0x7cf78c,
             0x7e1278, 0x7d515e, 0x7d5258):
        wanted[a] = row
    if 0x7cf77f <= a <= 0x7cf7c0:
        body_wrap.append(row)
    if 0x7cf6b1 <= a <= 0x7cf6e8:
        body_b1.append(row)

# auditor claim B3: call-return EAX definition at 0x7cf6c2
chk('call_7cf6c2_opcode', wanted[0x7cf6c2][1], 'ff1598127e00')
chk('call_7cf6c2_mnemonic', wanted[0x7cf6c2][2], 'call')
chk('call_7cf6c2_operand', wanted[0x7cf6c2][3], 'dword ptr [0x7e1298]')
chk('test_7cf6c8_does_not_write_eax', wanted[0x7cf6c8][2], 'test')
chk('store_7cf6ca_uses_eax', wanted[0x7cf6ca][3], 'dword ptr [0xb78b9c], eax')
# call-return EAX definition is implicit: confirm the call precedes the store and no EAX write in between
inter = [r for r in body_b1 if 0x7cf6c2 < r[0] < 0x7cf6ca and r[2] in ('mov', 'xor', 'pop', 'add', 'sub', 'inc', 'dec', 'lea', 'sete') and r[3].startswith('eax')]
chk('no_explicit_eax_write_between_call_and_store', inter, [])

# auditor claim B5: 0x7cf77f wrapper reads global and passes to 0x7e1278
first = min(body_wrap, key=lambda r: r[0])
last = None
for r in sorted(body_wrap, key=lambda x: x[0]):
    if r[2].startswith('ret'):
        last = r
        break
chk('wrapper_first_addr', hex(first[0]), '0x7cf77f')
chk('wrapper_first_ret_addr', hex(last[0]), '0x7cf79b')
chk('wrapper_reads_global', [hex(r[0]) for r in body_wrap if r[0] == 0x7cf786 and '0xb78b9c' in r[3]], ['0x7cf786'])
chk('wrapper_call_target', [hex(r[0]) for r in body_wrap if r[2] == 'call' and '0x7e1278' in r[3]], ['0x7cf78c'])
chk('wrapper_push_0x140', [hex(r[0]) for r in body_wrap if r[0] == 0x7cf77f and r[3] == '0x140'], ['0x7cf77f'])
chk('wrapper_push_0', [hex(r[0]) for r in body_wrap if r[0] == 0x7cf784 and r[3] == '0'], ['0x7cf784'])
# exact 4 rows from the audit, in order
seq = [(hex(r[0]), r[1], r[2], r[3]) for r in sorted(body_wrap, key=lambda x: x[0]) if r[0] in (0x7cf77f, 0x7cf784, 0x7cf786, 0x7cf78c)]
chk('wrapper_exact_sequence', seq,
    [('0x7cf77f', '6840010000', 'push', '0x140'),
     ('0x7cf784', '6a00', 'push', '0'),
     ('0x7cf786', 'ff359c8bb700', 'push', 'dword ptr [0xb78b9c]'),
     ('0x7cf78c', 'ff1578127e00', 'call', 'dword ptr [0x7e1278]')])

# PE anchor at 0x7e1278 slot raw32 to show it is an import slot, not resolved by static text
pe = pefile.PE(PEP, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
rva = 0x7e1278 - img
d = pe.get_data(rva, 8)
chk('slot_7e1278_pe_raw8', d.hex(), '700c4100640c4100')

# hygiene of the audit file itself
dat = open(AUDIT, 'rb').read()
chk('audit_cr', dat.count(b'\r'), 0)
chk('audit_backtick', dat.count(b'`'), 0)
chk('audit_ascii', all(b < 128 for b in dat), True)

print('AUDIT_RECOMPUTE_TOTAL', len(CHECKS), 'PASS', sum(CHECKS), 'FAIL', len(CHECKS)-sum(CHECKS))
if not all(CHECKS):
    raise SystemExit('AUDIT_RECOMPUTE_FAILED')
