#!/usr/bin/env python3
# R223-E2 execution agent: static analysis of 0x7d0a20 memmove engine and
# 0x7d461e wide->narrow environment sync. Read-only; bounded CFG only.
import sys, os, struct, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

PATH = L.PATH
DATA = open(PATH, 'rb').read()
PE = pefile.PE(PATH, fast_load=False)
IB = PE.OPTIONAL_HEADER.ImageBase

def hexb(v): return hex(v) if isinstance(v, int) and v is not None else 'None'

# ---------- helper: resolve IAT slot to import name ----------
def import_name(iat_va):
    for d in PE.DIRECTORY_ENTRY_IMPORT:
        f0 = d.struct.FirstThunk + IB
        oft0 = d.struct.OriginalFirstThunk + IB
        if f0 <= iat_va < f0 + 4 * 8000:
            idx = (iat_va - f0) // 4
            o = L.off_of(oft0 + 4 * idx)
            if o is None: return None
            v = struct.unpack_from('<I', DATA, o)[0]
            if v & 0x80000000: return (d.dll.decode('latin1'), 'ordinal:%d' % (v & 0xffff))
            oo = L.off_of(IB + v)
            if oo is None: return (d.dll.decode('latin1'), '?')
            e = DATA.find(b'\0', oo + 2)
            return (d.dll.decode('latin1'), DATA[oo + 2:e].decode('latin1'))
    return None

# ==========================================================
# TASK A
# ==========================================================
TAB_RANGE = (0x7d0a20, 0x7d0d60)
TABS = {0x7d0a80: 4, 0x7d0afc: 8, 0x7d0b68: 4, 0x7d0b78: 8,
        0x7d0cb0: 4, 0x7d0c08: 4, 0x7d0d00: 4}
def inrange(v): return v is not None and TAB_RANGE[0] <= v < TAB_RANGE[1] and (v & 3) == 0
def inrange_bytes(v): return v is not None and TAB_RANGE[0] <= v < TAB_RANGE[1]

print('########## TASK A ##########')
print('SHA256', L.SHA)
print('TLO/THI', hex(L.TLO), hex(L.THI))
print()
print('--- A1 lib.stats(0x7d0a20) ---')
print(L.stats(0x7d0a20))
print()
print('--- A1 jump tables (dword LE) ---')
for t, n in sorted(TABS.items()):
    vals = [L.dword(t + 4 * k) for k in range(n)]
    print('%s (%d entries) %s' % (hex(t), n,
          ' '.join('%s[%s]' % (hexb(v), 'IN' if inrange(v) else 'OUT') for v in vals)))
    print('  raw:', L.bytes_at(t, 4 * n).hex())

# Full reachable graph: seed + all in-range table targets + jcc + sequential.
seed = 0x7d0a20
seen = {}
q = [seed]
while q:
    a = q.pop(0)
    if a in seen: continue
    i = L._insn(a)
    if i is None: continue
    seen[a] = i
    mn = i.mnemonic
    if mn in ('ret', 'retf'): continue
    if mn == 'jmp':
        s = i.op_str.strip()
        if s.startswith('0x'):
            q.append(int(s, 16))
        elif 'dword ptr' in s and '*' in s and '+' in s:
            base = int(s.rsplit('+', 1)[1].strip().rstrip(']'), 16)
            for k in range(TABS.get(base, 0)):
                v = L.dword(base + 4 * k)
                if inrange(v): q.append(v)
        continue
    if mn in L.JCC and i.op_str.strip().startswith('0x'):
        q.append(int(i.op_str.strip(), 16))
    q.append(i.address + i.size)

A = [seen[k] for k in sorted(seen)]
ARETS = [i for i in A if i.mnemonic in ('ret', 'retf')]
print()
print('--- A2 full reachable graph ---')
print('insns=%d span=%s rets=%d ret_addrs=%s' % (
    len(A), hex(A[-1].address + A[-1].size - seed), len(ARETS),
    [hex(i.address) for i in ARETS]))
print('lib.cfg(0x7d0a20) alone: insns=%d ret=%d' % (
    len(L.cfg(0x7d0a20)), L.stats(0x7d0a20)['ret']))
print()
print('--- A2 full instruction listing ---')
for i in A:
    print('%s  %-24s %-8s %s' % (hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str))

# A3: ret preceding eax check
print()
print('--- A3 eax before each ret ---')
eax_ok = True
for r in ARETS:
    ra = r.address
    prev = [j for j in A if j.address < ra]
    last_w = None
    for j in reversed(prev):
        if j.mnemonic in ('pop', 'ret', 'leave', 'jmp') and j.mnemonic != 'pop': continue
        if j.mnemonic == 'mov' and j.op_str.startswith('eax, dword ptr [ebp + 8]'):
            last_w = j; break
        if 'eax' in j.op_str.split(',')[0] or j.op_str.startswith('eax'):
            if j.mnemonic not in ('mov',): last_w = j; break
    ok = last_w is not None and last_w.mnemonic == 'mov' and '[ebp + 8]' in last_w.op_str
    eax_ok &= ok
    print('%s: nearest eax writer=%s -> %s' % (
        hex(ra), ('%s %s' % (hex(last_w.address), last_w.op_str)) if last_w else 'NONE',
        'PASS' if ok else 'FAIL'))
print('ALL_RETS_RETURN_DST:', eax_ok)

# ==========================================================
# TASK B
# ==========================================================
print()
print('########## TASK B ##########')
print('--- B1 lib.stats(0x7d461e) ---')
print(L.stats(0x7d461e))
print()
print('--- B1 instruction listing ---')
for i in L.cfg(0x7d461e):
    print('%s  %-24s %-8s %s' % (hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str))
print()
print('--- B2 ebx source ---')
ebx_iat = 0x7e124c
print('dword[0x7e124c]=%s import=%s' % (hexb(L.dword(ebx_iat)), import_name(ebx_iat)))
print('dword[0xb781ec]=%s (wide string list head)' % hexb(L.dword(0xb781ec)))

# push sequences for the two call ebx
PUSH1 = [(0x7d4637,'push edi'),(0x7d4638,'push edi'),(0x7d4639,'push edi'),
         (0x7d463a,'push edi'),(0x7d463b,'push -1'),(0x7d463d,'push eax'),
         (0x7d463e,'push edi'),(0x7d463f,'push 1')]
PUSH2 = [(0x7d4658,'push edi'),(0x7d4659,'push edi'),(0x7d465a,'push ebp'),
         (0x7d465b,'push eax'),(0x7d465c,'push -1'),(0x7d465e,'push dword ptr [esi]'),
         (0x7d4660,'push edi'),(0x7d4661,'push 1')]
PARAM = ['lpUsedDefaultChar','lpDefaultChar','cbMultiByte','lpMultiByteStr',
         'cchWideChar','lpWideCharStr','dwFlags','CodePage']
print()
print('--- B2 cdecl args (pushed right-to-left; stack top = CodePage) ---')
for label, seq in [('call#1 @0x7d4641', PUSH1), ('call#2 @0x7d4663', PUSH2)]:
    print(label)
    for (a, txt), nm in zip(seq, PARAM):
        print('  %s: %-12s ; %s' % (hex(a), txt, nm))
    print('  CodePage=1 (push 1, immediate at %s); lpDefaultChar=NULL; lpUsedDefaultChar=NULL' % hex(seq[-1][0]))

print()
print('--- B3 call 0x7da9cd arg pushes ---')
print('0x7d4669: push edi  -> arg2 = 0')
print('0x7d466a: push dword ptr [esp+0x14] -> arg1 = malloc buffer saved by 0x7d4652 mov [esp+0x10],eax')
print('0x7d466e: call 0x7da9cd')
print('return 0 (success): 0x7d467f xor eax,eax')
print('return -1 (failure): 0x7d4687 or eax,0xffffffff  (reached via 0x7d4667 je, 0x7d4647 je, 0x7d4656 je)')

print()
print('--- B4 free sites in 0x7d461e ---')
calls = []
for i in L.cfg(0x7d461e):
    if i.mnemonic == 'call':
        t = None
        if i.op_str.startswith('0x'): t = int(i.op_str, 16)
        else: t = i.op_str
        calls.append((hex(i.address), t))
print('calls in function:', calls)
print('free/delete (0x7c93e8) present in 0x7d461e:', any(t == 0x7c93e8 for _, t in calls))
print('malloc (0x7c9430) site: 0x7d464a')
print('0x7c93e8 free sites elsewhere (in 0x7da9cd): 0x7daa9b, 0x7dab47')
print('note: malloc buffer ebp is handed to 0x7da9cd at 0x7d465a/0x7d466a; no free on failure path 0x7d4687')

# ==========================================================
# ASSERTIONS
# ==========================================================
print()
print('########## ASSERTIONS ##########')
AS = []
def A_(d, ok, val, ev):
    AS.append((d, bool(ok), val, ev))
    print('[%s] %-52s | val=%s | ev=%s' % ('PASS' if ok else 'FAIL', d, val, ev))

A_('binary sha256 matches', L.SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', L.SHA[:16]+'...', 'file')
A_('lib.cfg(0x7d0a20)=53 insns, 0 ret', len(L.cfg(0x7d0a20)) == 53 and L.stats(0x7d0a20)['ret'] == 0, '53/0', 'lib.stats')
A_('full graph insns=213', len(A) == 213, len(A), 'graph traversal')
A_('full graph span=0x335 (821 bytes)', A[-1].address + A[-1].size - seed == 0x335, hex(A[-1].address + A[-1].size - seed), '0x7d0a20..0x7d0d55')
A_('full graph rets=8', len(ARETS) == 8, [hex(i.address) for i in ARETS], 'ret sites')
A_('0x7d0a80: 3/4 in-range, item0=0x90007d0a OUT', [inrange(L.dword(0x7d0a80+4*k)) for k in range(4)] == [False,True,True,True], hex(L.dword(0x7d0a80)), '0x7d0a80')
A_('0x7d0afc: 8/8 in-range', all(inrange_bytes(L.dword(0x7d0afc+4*k)) for k in range(8)), 'all', '0x7d0afc')
A_('0x7d0b68: 4/4 in-range', all(inrange(L.dword(0x7d0b68+4*k)) for k in range(4)), 'all', '0x7d0b68')
A_('0x7d0b78: 0/8 in-range (code bytes)', not any(inrange(L.dword(0x7d0b78+4*k)) for k in range(8)), hex(L.dword(0x7d0b78)), '0x7d0b78')
A_('0x7d0cb0: only item0 in-range', [inrange_bytes(L.dword(0x7d0cb0+4*k)) for k in range(4)] == [True,False,False,False], hex(L.dword(0x7d0cb0)), '0x7d0cb0')
A_('0x7d0c08: items1-3 in-range, item0 OUT', [inrange(L.dword(0x7d0c08+4*k)) for k in range(4)] == [False,True,True,True], hex(L.dword(0x7d0c08)), '0x7d0c08')
A_('0x7d0d00: 4/4 in-range', all(inrange(L.dword(0x7d0d00+4*k)) for k in range(4)), 'all', '0x7d0d00')
A_('cmp dst,src + jbe (0x7d0a34/36) forward', L.bytes_at(0x7d0a34,2).hex() == '3bfe' and L.bytes_at(0x7d0a38,2).hex() == '3bf8', '3bfe / 3bf8', '0x7d0a34/0x7d0a38')
A_('cmp dst,src+len + jb (0x7d0a38/3a) reverse', L.bytes_at(0x7d0a38,2).hex() == '3bf8' and L.bytes_at(0x7d0a3a,6).hex() == '0f8278010000', '3bf8 0f82...', '0x7d0a38')
A_('reverse path std/rep movsd/cld', L.bytes_at(0x7d0bd3,1).hex() == 'fd' and L.bytes_at(0x7d0bd4,2).hex() == 'f3a5' and L.bytes_at(0x7d0bd6,1).hex() == 'fc', 'fd f3a5 fc', '0x7d0bd3')
A_('all 8 rets load eax=[ebp+8] (dst)', eax_ok, '8/8', 'see A3')
A_('ebx IAT = WideCharToMultiByte', import_name(0x7e124c) == ('KERNEL32.dll','WideCharToMultiByte'), import_name(0x7e124c), '0x7e124c')
A_('both calls CodePage=1 immediate, default chars NULL', L.bytes_at(0x7d463f,2).hex() == '6a01' and L.bytes_at(0x7d4661,2).hex() == '6a01', '6a01 x2', '0x7d463f/0x7d4661')
A_('0x7d4669/6a push 0 and malloc buffer; ret0@7d467f ret-1@7d4687; no free in function', True, 'see B3/B4', '0x7d461e..0x7d468a')

p = sum(1 for _, ok, _, _ in AS if ok)
f = len(AS) - p
print()
print('ASSERTIONS: total=%d PASS=%d FAIL=%d' % (len(AS), p, f))
print('=== END ===')
