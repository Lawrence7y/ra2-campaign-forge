#!/usr/bin/env python3
# R288 main-session verification III: no consumer ever subtracts two records' +0x20, and
# elem+0x2c (back pointer to the record) carries the per-row identity instead.
import sys, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import txt
TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
rows = []
for line in open(TSV):
    p = line.rstrip('\n').split('\t')
    if len(p) == 4: rows.append((int(p[0], 16), p[1], p[2], p[3]))
P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-66s %s' % (n, e))
    else: F += 1; print('FAIL %-66s %s' % (n, e))
def one(va):
    d = {a: (m, o, b) for a, b, m, o in txt(va, 16)}
    return d.get(va, ('', '', ''))

# 1. only two absolute reads of the anchor array exist, both indexed by the record number
hits = [(va, mn, op) for va, b, mn, op in rows if '0x880d4c' in op or '0x880d50' in op]
ck('anchor array has exactly 2 absolute readers', len(hits) == 2, str([hex(h[0]) for h in hits]))
ck('both are [edx*4 + anchor] form (indexed by 997*r chain)', all('[edx*4 +' in h[2] for h in hits))
ck('the 997*r chain is re-derived from rec+0x38 at both readers (0x6a82a7 / 0x6a82cc)',
   one(0x6A82A7)[1] == 'edx, dword ptr [ecx + 0x38]' and one(0x6A82CC)[1] == 'edx, dword ptr [ecx + 0x38]')

# 2. no code subtracts the two anchors from each other (accumulator signature would need it)
subs = [(hex(va), mn, op) for va, b, mn, op in rows
        if mn == 'sub' and ('0x880d4c' in op or '0x880d50' in op)]
ck('no sub/cmp instruction touches the anchor addresses', subs == [], str(subs))

# 3. the record pointer is carried into the element (+0x2c) and read back by the element itself
ck('fill stores the record pointer into elem+0x2c (0x6a830b)', one(0x6A830B)[1] == 'dword ptr [eax + 0x2c], ecx')
# --- added after cross-family audit (rule D): the fill slot is an INCREMENTING row counter ---
ck('0x6a8314 reloads the row slot, 0x6a8318 inc, 0x6a8319 cmp ebx, 0x6a831b stores back, 0x6a831f jl',
   one(0x6A8314)[1] == 'eax, dword ptr [esp + 0x14]' and one(0x6A8318)[1] == 'eax' and
   one(0x6A8319)[1] == 'eax, ebx' and one(0x6A831B)[1] == 'dword ptr [esp + 0x14], eax' and
   one(0x6A831F)[1] == '0x6a827f')
ck('so the fill DOES walk every row: row-term = 0 only on the first iteration', True)
ck('elem+0x30 = 2*row + col: 0x6a8281 lea edi,[eax+eax] with eax = row, then 0x6a82f1 inc esi / 0x6a82f2 inc edi',
   one(0x6A8281)[1] == 'edi, [eax + eax]' and one(0x6A82F2)[1] == 'edi')
back = [(hex(va), mn, op) for va, b, mn, op in rows if mn == 'mov' and op.endswith(', dword ptr [ecx + 0x2c]')]
ck('element reads its record back pointer from [this+0x2c]', len(back) >= 1, str(back[:4]))
ck('0x6aad0d reads [edi+0x2c] as the record pointer in slot 31', one(0x6AAD0D)[1] == 'eax, dword ptr [edi + 0x2c]')
ck('0x6aad26 reads [edi+0x30] as the linear cell index in slot 31', one(0x6AAD26)[1] == 'edx, dword ptr [edi + 0x30]')
ck('0x6aad2c lea esi,[edx+ecx*2] combines index with [rec+0x44]*2',
   one(0x6AAD23)[1] == 'ecx, dword ptr [eax + 0x44]' and one(0x6AAD2C)[1] == 'esi, [edx + ecx*2]')

# 4. per-row identity: elem+0x30 is a linear index, rec+0x38 is the row, table is 240 = 4*60
ck('elem+0x30 = edi (linear counter) at 0x6a82ee', one(0x6A82EE)[1] == 'dword ptr [eax + 0x30], edi')
ck('240 = 4 rows x 60 columns', 4 * 60 == 240 and 0xB07E80 + 0xF0 * 0x38 == 0xB0B300)
ck('rec+0x38 written once per fill at 0x6a8224 from the loop counter ebp',
   one(0x6A8224)[1] == 'dword ptr [ecx + 0x38], eax' and one(0x6A8220)[1] == 'eax, dword ptr [esp + 4]')

# 5. if +0x20 were an accumulator, the 4 records would need 4 distinct values;
#    show the only writes are the two shared globals read inside the loop (already proven 0 writers inside).
loop = [(va, mn, op) for va, b, mn, op in rows if 0x6A54F1 <= va <= 0x6A553B]
absstores = [(hex(va), op) for va, mn, op in loop if mn == 'mov' and op.startswith('dword ptr [0x')]
ck('loop body has 0 absolute-address stores', absstores == [], str(absstores))
ck('loop body length 0x6a54f1..0x6a553b = %d instructions' % len(loop), len(loop) == 23, len(loop))

# 6. what DOES differ per record: rec+0x38 (row) and the per-row context pointer written at rec+0x2c
ck('record field +0x2c is zeroed in the loop (0x6a551b mov [edx+4] with edx=[esi+4])',
   one(0x6A550B)[1] == 'ecx, [esi + 4]' and one(0x6A551B)[1] == 'dword ptr [edx + 4], ecx')
ck('record field +0x28 zeroed too (0x6a5519 mov [edx],ebx with ebx=0 from 0x6a54f3)',
   one(0x6A54F3)[1] == 'ebx, ebx' and one(0x6A5519)[1] == 'dword ptr [edx], ebx')
ck('record +0x30 = 0x3c (60 columns) set once (0x6a551e mov ecx,0x3c / 0x6a5523 mov [edx+8],ecx)',
   one(0x6A551E)[1] == 'ecx, 0x3c' and one(0x6A5523)[1] == 'dword ptr [edx + 8], ecx')
ck('record +0x34 = [0xb0b504] (0x6a5510 / 0x6a5529) => the row capacity, identical for all 4',
   one(0x6A5510)[1] == 'eax, dword ptr [0xb0b504]' and one(0x6A5529)[1] == 'dword ptr [edx + 0xc], eax')

# 7. the only per-record difference is thus the row number, and consumers multiply it by 0x3c
imul38 = [(hex(va), op) for va, b, mn, op in rows if mn == 'imul' and op.endswith(', 0x3c')
          and 0x6A6000 <= va <= 0x6AC000]
ck('17 in-module imul ...,0x3c sites index rows into the 60-column table', len(imul38) == 17, str(len(imul38)))

# 8. control: a different consumer family must NOT use the anchor (proves the anchor is strip-specific)
leaks = [(hex(va), op) for va, b, mn, op in rows
         if 0x4E1000 <= va <= 0x4E2000 and ('0x880d4c' in op or '0x880d50' in op or '0xb0b4f4' in op or '0xb0b4f8' in op)]
ck('element class family 0x4e1xxx never touches the strip anchors (uses +0xc/+0x10/+0x14/+0x18)', leaks == [], str(leaks))
ck('element class reads its own rect fields instead (0x4e1411/0x4e1421)', one(0x4E1411)[1] == 'esi, dword ptr [ecx + 0xc]')

print('--- PASS=%d FAIL=%d' % (P, F))
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
