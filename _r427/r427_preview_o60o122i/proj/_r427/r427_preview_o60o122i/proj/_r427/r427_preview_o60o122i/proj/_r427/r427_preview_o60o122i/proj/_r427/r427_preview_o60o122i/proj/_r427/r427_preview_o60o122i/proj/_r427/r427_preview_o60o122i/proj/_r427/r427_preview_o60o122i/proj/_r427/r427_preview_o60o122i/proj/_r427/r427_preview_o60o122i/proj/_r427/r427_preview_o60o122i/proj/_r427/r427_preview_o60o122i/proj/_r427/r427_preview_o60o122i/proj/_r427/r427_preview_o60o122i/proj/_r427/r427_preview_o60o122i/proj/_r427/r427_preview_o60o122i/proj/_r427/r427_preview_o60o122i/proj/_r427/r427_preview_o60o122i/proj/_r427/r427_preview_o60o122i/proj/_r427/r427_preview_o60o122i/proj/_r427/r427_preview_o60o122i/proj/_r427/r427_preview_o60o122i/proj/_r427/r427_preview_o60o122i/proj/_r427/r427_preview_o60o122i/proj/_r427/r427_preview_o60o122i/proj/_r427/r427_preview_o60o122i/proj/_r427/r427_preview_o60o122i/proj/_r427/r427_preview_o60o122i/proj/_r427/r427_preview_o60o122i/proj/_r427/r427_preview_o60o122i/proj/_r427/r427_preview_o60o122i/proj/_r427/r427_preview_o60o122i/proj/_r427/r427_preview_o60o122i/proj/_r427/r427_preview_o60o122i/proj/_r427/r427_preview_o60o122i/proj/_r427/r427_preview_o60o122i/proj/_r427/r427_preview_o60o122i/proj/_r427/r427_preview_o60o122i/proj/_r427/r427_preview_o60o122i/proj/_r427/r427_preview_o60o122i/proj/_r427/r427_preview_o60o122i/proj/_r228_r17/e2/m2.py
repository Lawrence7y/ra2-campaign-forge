# R228 e2 assertion self-test. Read-only. No backticks in output.
# 30 assertions incl. positive controls and negative controls.
import sys
sys.path.insert(0, '_r228_r17')
import lib_r228 as L

PASS = 0
FAIL = 0


def ck(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('PASS', msg)
    else:
        FAIL += 1
        print('FAIL', msg)


def stack(ins, off):
    import re
    pat = re.compile(r'\[ebp\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]')
    recs = []
    for a, sz, mn, op in ins:
        parts = op.split(',')
        for idx, od in enumerate(parts):
            m = pat.search(od)
            if not m:
                continue
            tok = m.group(1)
            v = int(tok, 16) if tok.lower().startswith('0x') else int(tok)
            if v == off:
                wr = (idx == 0 and mn in ('mov', 'movzx', 'movsx', 'lea', 'pop', 'xchg'))
                recs.append((a, mn, 'write' if wr else 'read'))
    return recs


def landmark(ins, va, mn_part=None, op_part=None):
    for a, sz, mn, op in ins:
        if a == va:
            if mn_part is not None and mn != mn_part:
                return False
            if op_part is not None and op_part not in op:
                return False
            return True
    return False


e1 = L.extent(0x7d468c)
e2 = L.extent(0x7d46b9)
e3 = L.extent(0x7d6cf0)
e4 = L.extent(0x7cd790)

# ---- F1: 0x7d468c ----
ck(e1 is not None, 'F1 extent exists')
s1, en1, i1 = e1
ck(len(i1) == 18, 'F1 count == 18 (positive control)')
ck(s1 == 0x7d468c, 'F1 start == 0x7d468c')
ck(en1 == 0x7d46b9, 'F1 end == 0x7d46b9')
ck(L.rets(i1) == [0x7d46b8], 'F1 single ret at 0x7d46b8')
ck(L.calls(i1) == [(0x7d46ac, 'call', '0x7d46b9')], 'F1 sole call -> 0x7d46b9 at 0x7d46ac')
ck(len(stack(i1, 8)) == 2 and 'read' in [x[2] for x in stack(i1, 8)], 'F1 [ebp+8] accessed twice incl read')
ck(len(stack(i1, 0x10)) == 2, 'F1 [ebp+0x10] accessed twice')
ck(len(stack(i1, 0xc)) == 2, 'F1 [ebp+0xc] accessed twice')
ck(len(stack(i1, 0x14)) == 0, 'F1 [ebp+0x14] unused (positive control)')
ck(len(stack(i1, 0x14)) != 1, 'F1 [ebp+0x14] reads != 1 (negative control)')
ck(len(stack(i1, 0x18)) == 0 and len(stack(i1, 0x18)) != 2, 'F1 [ebp+0x18] 0 not 2 (negative control)')
ck(landmark(i1, 0x7d468f, 'cmp', '0xa'), 'F1 0x7d468f cmp [ebp+0x10],0xa (base check)')
ck(landmark(i1, 0x7d4695, 'cmp', '0'), 'F1 0x7d4695 cmp [ebp+8],0 (sign check)')
ck(landmark(i1, 0x7d4699, 'jge', '0x7d46a1'), 'F1 0x7d4699 jge routes normal path')
ck(len(i1) != 17, 'F1 count != 17 (negative control)')

# ---- F2: 0x7d46b9 ----
ck(e2 is not None, 'F2 extent exists')
s2, en2, i2 = e2
ck(s2 == 0x7d46b9 and en2 == 0x7d4715, 'F2 range [0x7d46b9,0x7d4715)')
ck(len(i2) == 47 and len(i2) != 46, 'F2 count 47 not 46 (pos+neg)')
ck(L.rets(i2) == [0x7d4714], 'F2 single ret at 0x7d4714')
ck(L.calls(i2) == [], 'F2 contains no call instructions')
ck(landmark(i2, 0x7d46cb, 'mov', '0x2d'), 'F2 emits 0x2d minus sign at 0x7d46cb')
ck(landmark(i2, 0x7d46dc, 'div', '[ebp + 0x10]'), 'F2 divides by base [ebp+0x10]')
ck(landmark(i2, 0x7d46ef, 'add', '0x57'), 'F2 digit >=10 uses add bl,0x57 (a-f)')
ck(landmark(i2, 0x7d46f4, 'add', '0x30'), 'F2 digit <=9 uses add bl,0x30')
ck(len(stack(i2, 0x14)) == 1, 'F2 [ebp+0x14] sign flag read once')
ck(len(stack(i2, 0x18)) == 0, 'F2 [ebp+0x18] unused')

# ---- push-order reconstruction for the F1 -> F2 call ----
seq = [(a, mn, op) for a, sz, mn, op in i1 if mn.startswith('push')]
push_hits = [op for a, mn, op in seq]
ck(len(seq) == 7, 'F1 seven push instructions total (positive control)')
ck('ebp' in push_hits, 'F1 prologue push ebp')
ck('dword ptr [ebp + 8]' in push_hits and 'dword ptr [ebp + 0xc]' in push_hits, 'F1 pushes value and buffer to F2')
ck('0xa' in push_hits and '1' in push_hits and '0' in push_hits, 'F1 pushes base 0xa / flag 1 special and flag 0 default')

# ---- F3: 0x7d6cf0 ----
ck(e3 is not None, 'F3 extent exists')
s3, en3, i3 = e3
ck(len(i3) == 32 and s3 == 0x7d6cf0 and en3 == 0x7d6d2a, 'F3 range/count [0x7d6cf0,0x7d6d2a) 32')
ck(L.rets(i3) == [0x7d6d29] and L.calls(i3) == [], 'F3 ret 0x7d6d29, no calls')
ck(L.global_refs(i3) == [], 'F3 no absolute global refs')
ck(landmark(i3, 0x7d6d0b, 'bts', '[esp]'), 'F3 bts [esp],eax builds 256-bit charset bitmap')
ck(landmark(i3, 0x7d6d1b, 'bt', '[esp]'), 'F3 bt [esp],eax tests membership')
ck(landmark(i3, 0x7d6d21, 'lea', '[esi - 1]'), 'F3 returns esi-1 pointer on hit')
ck(len(stack(i3, 0x10)) == 0, 'F3 [ebp+0x10] unused')
ck(len(i3) != 31, 'F3 count != 31 (negative control)')

# ---- F4: 0x7cd790 ----
ck(e4 is not None, 'F4 extent exists')
s4, en4, i4 = e4
ck(len(i4) == 35 and s4 == 0x7cd790 and en4 == 0x7cd7ce, 'F4 range/count [0x7cd790,0x7cd7ce) 35')
ck(L.rets(i4) == [0x7cd7cd] and L.calls(i4) == [], 'F4 ret 0x7cd7cd, no calls')
ck(L.global_refs(i4) == [], 'F4 no absolute global refs')
ck(landmark(i4, 0x7cd7ab, 'bts', '[esp]'), 'F4 bts [esp],eax builds bitmap')
ck(landmark(i4, 0x7cd7c0, 'bt', '[esp]'), 'F4 bt [esp],eax tests membership')
ck(landmark(i4, 0x7cd7b4, 'or', '0xffffffff'), 'F4 ecx=-1 index init')
ck(landmark(i4, 0x7cd7c6, 'mov', 'ecx'), 'F4 returns ecx index in eax at 0x7cd7c6')
ck(len(stack(i4, 0x10)) == 0, 'F4 [ebp+0x10] unused')
ck(len(i4) != 34, 'F4 count != 34 (negative control)')

# ---- call-site scan (streaming, detail=False) ----
ends, cnt = L.build_endmap(L.TEXT_VA0, L.TEXT_VA1)
starts = set(ends.values())
blob = L.bytes_at(L.TEXT_VA0, L.TEXT_VA1 - L.TEXT_VA0)
sites = {}
for site, tgt in L.e8_targets(blob, L.TEXT_VA0):
    if site not in starts:
        continue
    insn = L.insn_at(site)
    if insn and insn[2] == 'call' and L._tgt(insn[3]) is not None:
        sites.setdefault(L._tgt(insn[3]), []).append(site)
ck(len(sites.get(0x7d468c, [])) == 5, 'F1 has 5 E8 call sites (positive control)')
ck(len(sites.get(0x7d46b9, [])) == 3, 'F2 has 3 E8 call sites')
ck(0x7d46ac in sites.get(0x7d46b9, []), 'F1 calls F2 at 0x7d46ac (nested, not reverse)')
ck(len(sites.get(0x7d6cf0, [])) == 2, 'F3 has 2 E8 call sites')
ck(len(sites.get(0x7cd790, [])) == 4, 'F4 has 4 E8 call sites')
ck(len(sites.get(0x7d468c, [])) != 4, 'F1 sites != 4 (negative control)')

# ---- wildcard byte-anchor checks ----
ck(L.bytes_at(0x7d468f, 4) == bytes.fromhex('837d100a'), 'F1 cmp bytes 837d100a')
ck(L.bytes_at(0x7d4695, 4) == bytes.fromhex('837d0800'), 'F1 cmp bytes 837d0800')
ck(L.bytes_at(0x7d46cb, 3) == bytes.fromhex('c6012d'), 'F2 minus-sign bytes c6012d')
ck(L.bytes_at(0x7d6d0b, 4) == bytes.fromhex('0fab0424'), 'F3 bts bytes 0fab0424')
ck(L.bytes_at(0x7cd7c0, 4) == bytes.fromhex('0fa30424'), 'F4 bt bytes 0fa30424')
ck(L.bytes_at(0x7d6d11, 3) == bytes.fromhex('8b7508'), 'F3 mov esi,[ebp+8] bytes 8b7508')
ck(L.bytes_at(0x7cd7b1, 3) == bytes.fromhex('8b7508'), 'F4 mov esi,[ebp+8] bytes 8b7508')

print('TOTAL', PASS + FAIL, 'PASS', PASS, 'FAIL', FAIL)
sys.exit(0 if FAIL == 0 else 1)
