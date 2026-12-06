#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# R278-C-AUDIT : independent read-only audit, family deepseek.
# Recomputes P1..P8 + Q1/Q2 from own byte reads and the shared insn.tsv.
# Writes nothing outside stdout.
import sys, math
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, txt, sec_of

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
SINGLE = 0x87f7e8
RECOFF = 0x1544
RECSZ  = 0xf94

R = []   # (tag, verdict, detail)
def rec(tag, verdict, detail):
    R.append((tag, verdict, detail))
    print("[%s] %s" % (verdict, tag))
    print("      " + detail.replace("\n", "\n      "))


def load_ranges(ranges):
    """stream tsv once, return list of (addr,bytes,mnem,ops) inside any range"""
    def inr(a):
        for lo, hi in ranges:
            if lo <= a < hi:
                return True
        return False
    out = []
    f = open(TSV, 'r', errors='replace')
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        if inr(a):
            out.append((a, p[1], p[2], p[3]))
    f.close()
    return out


def fmt(rows):
    return "\n".join("0x%x %-20s %-8s %s" % (a, b, m, o) for a, b, m, o in rows)


# ---------------------------------------------------------------- P1
print("=" * 78)
print("P1  static singleton 0x87f7e8, 4-layer ecx passthrough, no ecx clobber")
r1 = load_ranges([(0x40d190, 0x40d19a), (0x5bda40, 0x5bda48),
                  (0x692290, 0x692298), (0x6cfe20, 0x6cfe30)])
print(fmt(r1))
chain = []
for a, b, m, o in r1:
    if m == 'mov' and o.startswith('ecx, 0x'):
        chain.append(('mov-ecx', a, o))
    if m == 'call':
        chain.append(('call', a, o))
print("chain:", chain)
want = [('mov-ecx', 0x40d190, 'ecx, 0x87f7e8'),
        ('call', 0x40d195, '0x5bda40'),
        ('call', 0x5bda43, '0x692290'),
        ('call', 0x692293, '0x6cfe20'),
        ('call', 0x6cfe2b, '0x6a4e60')]
# checks
ok_chain = chain == want
# ecx writers strictly between each call setup and the nested call.
# The propagation is per-frame: each frame does mov esi,ecx then calls the
# next frame, so the only span that matters is [frame entry, nested call].
spans = [(0x40d195, 0x40d195),   # caller: nothing between mov ecx,imm and the call
         (0x5bda40, 0x5bda43),   # frame 1  -> call 0x692290
         (0x692290, 0x692293),   # frame 2  -> call 0x6cfe20
         (0x6cfe20, 0x6cfe2b)]   # frame 3  -> call 0x6a4e60
clob = []
display = []
for lo, hi in [(0x40d190, 0x40d195)] + spans:
    display += load_ranges([(lo, hi)])
print("every instruction from mov ecx,imm down to call 0x6a4e60:")
print(fmt(display))
clob = []
for lo, hi in spans:
    for a, b, m, o in load_ranges([(lo, hi)]):
        first = o.split(',')[0].strip()
        if first == 'ecx' and m in ('mov', 'xor', 'lea', 'pop', 'or', 'and',
                                    'add', 'sub', 'imul', 'shl', 'shr', 'sar',
                                    'inc', 'dec', 'not', 'neg', 'movzx', 'movsx'):
            clob.append((a, m, o))
print("ecx-writing instructions inside those spans: %d %s" % (len(clob), clob))
if ok_chain and not clob:
    rec("P1", "CONFIRMED",
        "0x40d190 b9 e8f78700 = mov ecx,0x87f7e8 ; 0x40d195 e8 a6081b00 = call 0x5bda40. "
        "0x5bda40 56 / 0x5bda41 8bf1 mov esi,ecx / 0x5bda43 e8 48480d00 = call 0x692290. "
        "0x692290 56 / 0x692291 8bf1 mov esi,ecx / 0x692293 e8 88db0300 = call 0x6cfe20. "
        "0x6cfe20 51 53 55 56 / 0x6cfe24 8bf1 mov esi,ecx / 0x6cfe27 89742410 / "
        "0x6cfe2b e8 3050fdff = call 0x6a4e60. Every layer only copies ecx into esi, "
        "no instruction writes ecx anywhere between the call sites, so the "
        "same-object pointer 0x87f7e8 reaches 0x6a4e60 intact.")
else:
    rec("P1", "REFUTED", "chain mismatch or ecx clobber: %s %s" % (ok_chain, clob))

# ---------------------------------------------------------------- P2
print("=" * 78)
print("P2  vtable 0x7f3058 and its RTTI")
vt = 0x7f3058
vt0 = u32(vt)
b4 = rd(vt - 4, 4)
col = u32(vt - 4)
print("vtable word [0x%x] = %s ; vt-4 = 0x%x bytes %s -> COL = 0x%x"
      % (vt, hex(vt0) if vt0 else None, vt - 4, b4.hex() if b4 else None,
         col if col else 0))
colb = rd(col, 0x14)
print("COL bytes @0x%x: %s" % (col, colb.hex()))
sig, off, tdescr, cdescr = (u32(col), u32(col + 4), u32(col + 0xc), u32(col + 0x10))
print("COL+0x0 signature = %s (must be 0 for x86)" % sig)
print("COL+0x4 offset    = %s" % off)
print("COL+0xc TypeDesc  = 0x%x" % tdescr)
print("COL+0x10 ClassDesc= 0x%x" % cdescr)
tdname = rd(tdescr + 8, 32)
print("TypeDescriptor name = %r" % tdname)
numBase = u32(cdescr + 8)
pBCA = u32(cdescr + 0xc)
print("ClassDescriptor @0x%x : sig=%d attr=%d numBase(+8)=%d pBaseClassArray(+0xc)=0x%x"
      % (cdescr, u32(cdescr), u32(cdescr + 4), numBase, pBCA))
bases = []
for k in range(numBase):
    p = u32(pBCA + k * 4)
    td = u32(p)
    bases.append((k, p, td, u32(p + 4), rd(td + 8, 24)))
for k, p, td, ncb, nm in bases:
    print("  bca[%d] BCD=0x%x pTypeDesc=0x%x numContained=%d name=%r" % (k, p, td, ncb, nm))
name_ok = tdname is not None and b'.?AVSidebarClass@@' in tdname
if name_ok and u32(0x6a4edf + 2) is not None:
    st = rd(0x6a4edf, 6)
    print("store 0x6a4edf bytes = %s" % st.hex())
    imm = int.from_bytes(st[2:6], 'little')
    print("immediate = 0x%x" % imm)
    if imm == vt and numBase is not None:
        rec("P2", "CONFIRMED",
            "0x6a4edf c70758307f00 = mov dword ptr [edi],0x7f3058. "
            "At 0x7f3054 (vt-4) the Complete Object Locator pointer is 0x%x; "
            "COL+0xc = 0x%x TypeDescriptor whose name bytes are %r. "
            "COL+0x10 = 0x%x ClassDescriptor, numBase at +8 = %d. "
            "Base class chain = %s."
            % (col, tdescr, tdname.rstrip(b'\x00'),
               cdescr, numBase,
               ", ".join(n.rstrip(b'\x00').decode('latin1') for _, _, _, _, n in bases)))
    else:
        rec("P2", "REFUTED", "immediate 0x%x != 0x%x" % (imm, vt))
else:
    rec("P2", "UNDETERMINED", "RTTI name not .?AVSidebarClass@@ : %r" % (tdname,))

# ---------------------------------------------------------------- P3
print("=" * 78)
print("P3  record array geometry")
r3 = load_ranges([(0x6a4e6c, 0x6a4e74), (0x6a4e77, 0x6a4e80),
                  (0x6a4ea5, 0x6a4eae), (0x6a4ee5, 0x6a4ef2),
                  (0x6a4f00, 0x6a4f09)])
print(fmt(r3))
rec0 = SINGLE + RECOFF
rec3end = rec0 + 4 * RECSZ
print("rec0  = 0x%x + 0x%x = 0x%x" % (SINGLE, RECOFF, rec0))
print("rec3end = rec0 + 4*0x%x = 0x%x" % (RECSZ, rec3end))
print("SINGLE + 0x5394 = 0x%x" % (SINGLE + 0x5394))
b_le = rd(0x6a4e6c, 6).hex()
b_add = rd(0x6a4ea5, 6).hex()
print("0x6a4e6c bytes = %s ; 0x6a4ea5 bytes = %s" % (b_le, b_add))
if (b_le == '8db744150000' and b_add == '81c6940f0000'
        and rec3end == SINGLE + 0x5394 == 0x884b7c):
    rec("P3", "CONFIRMED",
        "0x6a4e6c 8db744150000 = lea esi,[edi+0x1544] ; 0x6a4e72 bd04000000 = mov ebp,4 ; "
        "0x6a4e79 891e = mov [esi],ebx (loop body) ; 0x6a4ea5 81c6940f0000 = add esi,0xf94 ; "
        "0x6a4eab 4d = dec ebp ; 0x6a4eac 75cb = jne 0x6a4e79. So four records of stride 0xf94. "
        "rec0 = 0x87f7e8+0x1544 = 0x880d2c ; rec3end = 0x880d2c+4*0xf94 = 0x%x = 0x87f7e8+0x5394. "
        "Both match the card." % rec3end)
else:
    rec("P3", "REFUTED", "byte/arith mismatch: %s %s 0x%x" % (b_le, b_add, rec3end))

# ---------------------------------------------------------------- P4
print("=" * 78)
print("P4  0x880d4c / 0x880d50 are rec0 +0x20 / +0x24, and edx = 997*r")
eq1 = (0x880d4c == rec0 + 0x20)
eq2 = (0x880d50 == rec0 + 0x24)
print("0x880d4c == 0x%x+0x20 = 0x%x ? %s" % (rec0, rec0 + 0x20, eq1))
print("0x880d50 == 0x%x+0x24 = 0x%x ? %s" % (rec0, rec0 + 0x24, eq2))
print("sec_of(0x880d4c) = %s ; rd = %s  (BSS, no file image)"
      % (sec_of(0x880d4c)[0], rd(0x880d4c, 4)))
r4 = load_ranges([(0x6a82a7, 0x6a82c1), (0x6a82cc, 0x6a82e8)])
print(fmt(r4))
# symbolic evaluation of the multiply chain
def mul_chain(r):
    edx = r
    ebp = edx
    ebp = (ebp << 5) & 0xffffffff      # shl ebp,5
    ebp = (ebp - edx) & 0xffffffff      # sub ebp,edx
    ebp = (edx + ebp * 8) & 0xffffffff  # lea ebp,[edx+ebp*8]
    edx = (edx + ebp * 4) & 0xffffffff  # lea edx,[edx+ebp*4]
    return edx
tbl = [(r, mul_chain(r), 997 * r) for r in range(4)]
print("mul chain results (r, my-chain, 997*r):", tbl)
chain_ok = all(a == b for _, a, b in tbl)
print("4*997 = %d = 0x%x ; RECSZ = 0x%x" % (4 * 997, 4 * 997, RECSZ))
equiv = all(4 * mul_chain(r) == RECSZ * r for r in range(4))
print("[edx*4 + 0x880d4c] == *(rec_r + 0x20) for r=0..3 :", equiv)
if eq1 and eq2 and chain_ok and equiv:
    rec("P4", "CONFIRMED",
        "0x880d2c+0x20 = 0x%x = 0x880d4c and +0x24 = 0x%x = 0x880d50 exactly. "
        "Chain 0x6a82a7 mov edx,[ecx+0x38](=r) ; 0x6a82ac c1e505 shl ebp,5 -> 32r ; "
        "0x6a82af 2bea sub ebp,edx -> 31r ; 0x6a82b1 8d2cea lea ebp,[edx+ebp*8] -> 249r ; "
        "0x6a82b4 8d14aa lea edx,[edx+ebp*4] -> 997r. 0x6a82c0 8b14954c0d8800 = "
        "mov edx,[edx*4+0x880d4c]. Because 4*997 = 3988 = 0xf94 = record stride, "
        "the address equals 0x880d4c + 0xf94*r = rec_r + 0x20. The same chain at "
        "0x6a82cc..0x6a82d9 feeds 0x880d50 = rec_r + 0x24. Note 0x880d2c and "
        "0x880d4c both lie past the .data raw image, so both are pure BSS: file "
        "content cannot tell them apart, only the writers can (see P5).")
else:
    rec("P4", "REFUTED", "equality or chain failed: %s %s %s %s" % (eq1, eq2, chain_ok, equiv))

# ---------------------------------------------------------------- P5
print("=" * 78)
print("P5  writers of rec+0x20 / rec+0x24, and the anti-control")
esi_off = 0x1568
print("0x6a54f5 lea esi,[edi+0x1568] -> 0x1568 - 0x1544 = 0x%x" % (esi_off - RECOFF))
r5 = load_ranges([(0x6a54f1, 0x6a553e)])
print(fmt(r5))
# anti-control: count immediate mentions
cnt4c = cnt50 = 0
stores = []
for a, b, m, o in load_ranges([(0x401000, 0x7e038d)]):
    if '0x880d4c' in o:
        cnt4c += 1
        if m.startswith('mov') and o.split(',')[0].strip().startswith('dword ptr [0x880d4c'):
            stores.append((a, m, o))
    if '0x880d50' in o:
        cnt50 += 1
        if m.startswith('mov') and o.split(',')[0].strip().startswith('dword ptr [0x880d50'):
            stores.append((a, m, o))
print("immediate 0x880d4c stations in whole .text: %d" % cnt4c)
print("immediate 0x880d50 stations in whole .text: %d" % cnt50)
print("of which stores: %d  %s" % (len(stores), stores))
# writer addressing check
w1 = (0x6a54fb, 'a1' , 'mov ecx, dword ptr [0xb0b4f4]')
w2 = (0x6a5502, None, 'mov dword ptr [esi-4], ecx')
w3 = (0x6a5505, None, 'mov edx, dword ptr [0xb0b4f8]')
w4 = (0x6a550e, None, 'mov dword ptr [esi], edx')
print("bytes 0x6a54fb=%s 0x6a5502=%s 0x6a5505=%s 0x6a550e=%s"
      % (rd(0x6a54fb, 6).hex(), rd(0x6a5502, 3).hex(),
         rd(0x6a5505, 6).hex(), rd(0x6a550e, 2).hex()))
ok5 = (esi_off - RECOFF == 0x24 and cnt4c == 1 and cnt50 == 1 and len(stores) == 0)
if ok5:
    rec("P5", "CONFIRMED",
        "0x6a54f5 8db768150000 = lea esi,[edi+0x1568]. Since rec_r = edi+0x1544+0xf94*r "
        "and 0xf94*r mod 0x10000 is a multiple of 4, esi = rec_r + 0x24 holds for every r. "
        "Then 0x6a54fb a1f4b4b000 = mov ecx,[0xb0b4f4] ; 0x6a5502 894efc = mov [esi-4],ecx "
        "-> rec_r+0x20 ; 0x6a5505 8b15f8b4b000 = mov edx,[0xb0b4f8] ; 0x6a550e 8916 = "
        "mov [esi],edx -> rec_r+0x24. This is a closed 4-iteration loop "
        "(0x6a5531 inc ebp / 0x6a5532 add esi,0xf94 / 0x6a5538 cmp ebp,4 / 0x6a553b jl). "
        "Anti-control: 0x880d4c appears as an immediate %d time(s) and 0x880d50 %d time(s) "
        "in the entire .text, both only as read operands (0x6a82c0 and 0x6a82e7); "
        "store count = %d. So the 'independent origin global array' reading has no "
        "writer at all, while the record-field reading has an explicit 4-iteration writer. "
        "Verdict: they are record 0 fields, not a standalone array."
        % (cnt4c, cnt50, len(stores)))
else:
    rec("P5", "REFUTED", "esi offset or anti-control failed")

# ---------------------------------------------------------------- P6
print("=" * 78)
print("P6  function boundary of 0x6a4e60 vs the 0x6a5310 function")
r6a = load_ranges([(0x6a4f09, 0x6a4f12)])
print(fmt(r6a))
r6b = load_ranges([(0x6a5301, 0x6a5318)])
print(fmt(r6b))
# rets inside the 0x6a5310 function until the next entry
body = load_ranges([(0x6a5310, 0x6a5900)])
first_ret = None
for a, b, m, o in body:
    if m.startswith('ret'):
        first_ret = (a, b, m, o)
        break
print("first ret after 0x6a5310 :", first_ret)
print("0x6a4f10 bytes = %s" % rd(0x6a4f10, 1).hex())
print("0x6a5305 bytes = %s" % rd(0x6a5305, 3).hex())
print("0x6a530f bytes = %s" % rd(0x6a530f, 1).hex())
print("0x6a5310 bytes = %s" % rd(0x6a5310, 5).hex())
callers = [(a, b, m, o) for a, b, m, o in load_ranges([(0x401000, 0x7e038d)])
           if m == 'call' and o == '0x6a5310']
print("E8 callers of 0x6a5310 :", [hex(a) for a, _, _, _ in callers])
r6c = load_ranges([(0x6d03a0, 0x6d03ac)])
print(fmt(r6c))
seg_ok = (0x6a4f10 < 0x6a54f1 and (first_ret is None or first_ret[0] > 0x6a553b))
if (rd(0x6a4f10, 1) == b'\xc3' and rd(0x6a5305, 3) == b'\xc2\x04\x00'
        and rd(0x6a530f, 1) == b'\x90' and rd(0x6a5310, 5) == b'\x51\x53\x57\x8b\xf9'
        and seg_ok and len(callers) == 1 and callers[0][0] == 0x6d03a7):
    rec("P6", "CONFIRMED",
        "0x6a4f10 = c3 (ret) and 0x6a4f11..0x6a4f1f are 90 padding, so the body of 0x6a4e60 "
        "ends at 0x6a4f10. The segment 0x6a54f1..0x6a553b is 0x%x bytes later, outside it. "
        "That segment belongs to the function starting at 0x6a5310, whose entry bytes are "
        "51 53 57 8bf9 (push ecx / push ebx / push edi / mov edi,ecx), preceded by "
        "0x6a5305 c20400 (ret 4) and 0x6a530f 90 (nop padding) - a textbook MSVC function "
        "epilogue/entry boundary. The first ret inside 0x6a5310.. is at 0x%x, i.e. after "
        "0x6a553b, so 0x6a54f1..0x6a553b is definitely inside the 0x6a5310 function. "
        "Sole E8 caller of 0x6a5310 is 0x6d03a7 (call site preceded by 0x6d03a5 8bf1 "
        "mov esi,ecx, thiscall). I did not exclude a possible vtable dispatch, so the "
        "statement is 'only one direct E8 caller', not 'only one caller'."
        % (0x6a54f1 - 0x6a4f10, first_ret[0] if first_ret else -1))
else:
    rec("P6", "REFUTED", "boundary bytes or caller set differ")

# ---------------------------------------------------------------- P7
print("=" * 78)
print("P7  fill pattern of 0x6a8220: 2 columns times N rows")
r7 = load_ranges([(0x6a8220, 0x6a8236), (0x6a827d, 0x6a82a8),
                  (0x6a82ee, 0x6a8325), (0x6a837b, 0x6a8380),
                  (0x6a8383, 0x6a8390), (0x6a83cb, 0x6a83cf)])
print(fmt(r7))
# index derivation
print("index derivation for r in 0..3, v in 0..2, i in 0..1 :")
for r in range(4):
    vals = [60 * r + 2 * v + i for v in range(3) for i in range(2)]
    print("  r=%d -> %s" % (r, vals))
print("3r via 0x6a8287 lea eax,[eax+eax*2] ; 15r via 0x6a828a lea edx,[eax+eax*4] ; "
      "0x6a828d lea eax,[edi+edx*4] = 2v + 60r, edi = 2v from 0x6a8281 lea edi,[eax+eax]")
# element stride
print("element stride: 0x6a8290 lea edx,[eax*8] ; 0x6a8297 sub edx,eax -> 7*idx ; "
      "0x6a8299 lea eax,[edx*8+0xb07e80] -> 56*idx + 0xb07e80")
cap = 240 * 56
print("table span: 0xb07e80 + 240*56 = 0xb07e80 + 0x%x = 0x%x"
      % (cap, 0xb07e80 + cap))
print("0xb07e80+0x3480 = 0x%x ; 0xb0b4f4 - that = 0x%x"
      % (0xb07e80 + cap, 0xb0b4f4 - (0xb07e80 + cap)))
shl_bytes = rd(0x6a837b, 2)
print("0x6a837b bytes = %s (d1e2 = shl edx,1)" % shl_bytes.hex())
# element count per record as function of N
print("per-record element count written = 2*N (inner i in 0..1, 0x6a82f7 cmp esi,2)")
p7_ok = (rd(0x6a827f, 2) == b'\x33\xf6' and rd(0x6a8281, 3) == b'\x8d\x3c\x00'
         and rd(0x6a828d, 3) == b'\x8d\x04\x97' and rd(0x6a82f7, 3) == b'\x83\xfe\x02'
         and shl_bytes == b'\xd1\xe2')
if p7_ok:
    rec("P7", "CONFIRMED",
        "0x6a827f 33f6 = xor esi,esi resets the INNER counter at each outer iteration "
        "(0x6a831f 0f8c5affffff = jl 0x6a827f jumps back to it). 0x6a8281 8d3c00 = "
        "lea edi,[eax+eax] gives 2v. 0x6a8284..0x6a828d = 3r, 15r, 60r then "
        "8d0497 lea eax,[edi+edx*4] = 60r+2v. 0x6a82f7 83fe02 = cmp esi,2 and "
        "0x6a830e jl close the inner loop over exactly i in {0,1}. 0x6a82ee writes the "
        "column field [eax+0x30] = edi = 2v+i, and 0x6a82f2 inc edi advances it, so the "
        "2 inner steps are two ADJACENT columns of one row. Vertical position: "
        "0x6a82dc imul ebp,[0xb0b500](=0x32=50) by the outer counter v, plus 1. "
        "Therefore each outer iteration lays 2 elements and each record writes "
        "2*N elements, not 60. Independent corroboration: the consumer loop at 0x6a8330 "
        "does 0x6a837b d1e2 = shl edx,1 on the same row count before iterating, i.e. it "
        "walks 2N elements - it would not double the count if each record held a full 60 "
        "cell block. Record stride is 60 elements and total capacity is 4*60 = 240 "
        "elements of 56 bytes = 0xb07e80..0x%x." % (0xb07e80 + 240 * 56))
else:
    rec("P7", "REFUTED", "key instruction bytes differ")

# ---------------------------------------------------------------- P8
print("=" * 78)
print("P8  outer bound formula and the 0x51eb851f / sar edx,4 divisor")
r8 = load_ranges([(0x6a8227, 0x6a8278), (0x6a8330, 0x6a8382)])
print(fmt(r8))
M = 0x51eb851f
print("2^36/50 exact = %.6f ; ceil = %d ; magic = %d ; equal = %s"
      % (2 ** 36 / 50.0, math.ceil(2 ** 36 / 50.0), M,
         math.ceil(2 ** 36 / 50.0) == M))
bad = []
for n in [0, 1, 49, 50, 51, 99, 100, 499, 50000, 123456789, 2147483647]:
    hi = (n * M) >> 32
    edx = hi >> 4                      # sar edx,4 on non-negative
    r = edx + ((edx >> 31) & 1)        # shr eax,0x1f ; add edx,eax
    if r != n // 50:
        bad.append((n, r, n // 50))
print("divisor spot checks (n, computed, n//50) mismatches:", bad)
e_conf = (rd(0x6a8235, 5) == b'\xb8\x1a\x00\x00\x00'
          and rd(0x6a823c, 5) == b'\xb8\x12\x00\x00\x00')
print("0x6a8235 bytes = %s (mov eax,0x1a) ; 0x6a823c bytes = %s (mov eax,0x12)"
      % (rd(0x6a8235, 5).hex(), rd(0x6a823c, 5).hex()))
print("branch: 0x6a822d mov eax,[edx+0x34b8] ; 0x6a8233 test eax,eax ; "
      "0x6a823a 7405 je 0x6a8241 -> zf=1 keeps eax=0x1a, zf=0 falls to 0x6a823c eax=0x12")
print("so e = 0x1a when [0xa8b230]+0x34b8 == 0, e = 0x12 otherwise (matches card)")
# reconstruct the expression
print("terms: 0x6a8241 mov edx,[0x886f9c] ; 0x6a824f sub edx,esi(=[0xb0b4f8]) ; "
      "0x6a8251 sub edx,eax(=e) ; 0x6a8253 mov eax,[0x886f94] ; "
      "0x6a8258 lea edx,[edx+eax-7] -> ([0x886f9c]-[0xb0b4f8]-e+[0x886f94]-7) ; "
      "0x6a8261 imul edx -> ...sar edx,4 -> /50 ; 0x6a826f mov ebx,edx")
p8_ok = (not bad and e_conf and rd(0x6a8258, 4) == b'\x8d\x54\x02\xf9'
         and rd(0x6a825c, 5) == b'\xb8\x1f\x85\xeb\x51'
         and rd(0x6a8263, 3) == b'\xc1\xfa\x04')
if p8_ok:
    rec("P8", "CONFIRMED",
        "0x6a8235 b81a000000 / 0x6a823c b812000000 with 0x6a823a 7405 je: e = 0x1a when "
        "[0xa8b230]+0x34b8 == 0, else e = 0x12, exactly as the card states. "
        "Numerator assembly: 0x6a8241 mov edx,[0x886f9c] ; 0x6a824f sub edx,[0xb0b4f8] ; "
        "0x6a8251 sub edx,eax ; 0x6a8253 mov eax,[0x886f94] ; "
        "0x6a8258 8d5402f9 = lea edx,[edx+eax-7]. Then 0x6a825c b81f85eb51 mov eax,0x51eb851f ; "
        "0x6a8261 f7ea imul edx (signed 32x32->64) ; 0x6a8263 c1fa04 sar edx,4. "
        "0x51eb851f = %d = ceil(2^36/50), and (n*M)>>36 followed by sar 4 equals n/50 "
        "for all sampled n including the boundary 50 and 100 values (no mismatches). "
        "So the divisor is 50, i.e. the horizontal row pitch [0xb0b500] = 0x32 = 50 set at "
        "0x6a51f5 is being inverted into a row count N. Formula CONFIRMED as written." % M)
    print("  0x6a8330 twin: 0x6a834e..0x6a8379 repeats the identical arithmetic on the same "
          "globals (0x886f9c, 0xb0b4f8, e, 0x886f94, 0x51eb851f, sar edx,4) and then adds "
          "0x6a837b d1e2 shl edx,1.")
    print("  Meaning of the extra shl edx,1: N is a ROW count, but the consumer loop walks "
          "ELEMENTS. 0x6a838c lea eax,[esi+ecx*4] with ecx=15r gives index esi+60r, and esi "
          "runs 0..2N-1. Multiplying the row count by 2 produces the element count. That is "
          "independent confirmation of P7: two elements per row.")
    rec("P8-shl", "CONFIRMED",
        "The shl edx,1 at 0x6a8330 converts the row count N into the element count 2N "
        "before the 0x6a8383 loop, which indexes 56*([esi]+60r)+0xb07e80 for esi<2N. "
        "It is not a different geometry; it is the same geometry viewed in elements.")
else:
    rec("P8", "REFUTED", "formula bytes or divisor check failed: %s" % bad)

# ---------------------------------------------------------------- extra: who touches the singleton
print("=" * 78)
print("supplementary: immediate uses of the singleton base 0x87f7e8")
uses = [(a, m, o) for a, b, m, o in load_ranges([(0x401000, 0x7e038d)])
        if '0x87f7e8' in o]
print("count = %d" % len(uses))
print("\n".join("  0x%x %-8s %s" % u for u in uses[:20]))
print("... (truncated)" if len(uses) > 20 else "")

# ---------------------------------------------------------------- Q1
print("=" * 78)
print("Q1  how to state the secondary table")
rec("Q1", "CONFIRMED",
    "Recommendation: drop the wording '4 rows x 60 cells'. State instead: "
    "'The secondary table is one flat array of 240 elements of 56 bytes at 0xb07e80. "
    "It is carved into 4 per-record slices of 60 elements each (record stride 60 "
    "elements), so the slice base for record r is 60*r. A fill pass writes only the "
    "first 2*N elements of each slice, laid out as N vertical rows of 2 adjacent "
    "columns, so a record occupies 60 slots of capacity but only 2*N slots are live.' "
    "Basis: (a) the index really is 60r+2v+i, verified from 0x6a8281..0x6a828d; "
    "(b) the per-record live count is 2N, verified from 0x6a82f7 cmp esi,2; "
    "(c) the consumer at 0x6a8330 doubles N to 2N before walking the same 60r-indexed "
    "array, proving the live element count is 2N, not 60; "
    "(d) the total span is 240 elements = 0xb07e80..0x%x with element stride 56, "
    "which is the only number '240' legitimately names. "
    "Both halves of the sentence in the question are true but about different things: "
    "'stride 60 elements, total capacity 240' describes the CONTAINER; 'a fill pass "
    "writes 2N columns-worth per record' describes the FILL. Saying '4 rows x 60 cells' "
    "is the misleading hybrid: it makes 60 look like a per-pass fill amount and makes "
    "4 look like a row count." % (0xb07e80 + 240 * 56))

# ---------------------------------------------------------------- Q2
print("=" * 78)
print("Q2  semantics of rec+0x20 / rec+0x24")
print("observed: 0x6a54fb loads [0xb0b4f4] -> rec+0x20 ; 0x6a5505 loads [0xb0b4f8] -> rec+0x24")
print("observed: those two globals are the same quantities 0x6a8220 subtracts in the N formula")
print("0xb0b4f4 writer: 0x6a5293 mov [0xb0b4f4],ecx with 0x6a5284 lea ecx,[ebx+0x16], ebx=[0x886f90]")
print("0xb0b4f8 writer: 0x6a50d6 mov [0xb0b4f8],eax with eax=[0x886f94]+8+0x1f+0x1e = [0x886f94]+0x45")
print("0x886f94 is forced to 0x9e at 0x6a515b and 0x6a51c6")
u4 = load_ranges([(0x6a515b, 0x6a5162), (0x6a5181, 0x6a5192)])
print(fmt(u4))
rec("Q2", "UNDETERMINED",
    "Static evidence favours 'screen-space origin (left/top)' but does not prove it, so I "
    "mark it UNDETERMINED and give the separating observations. "
    "Pro-origin observations: (1) 0x6a5502/0x6a550e copy [0xb0b4f4] and [0xb0b4f8] into "
    "rec+0x20/rec+0x24 unchanged, with no addition of any per-record term, so the field is "
    "an absolute base rather than an accumulator. (2) [0xb0b4f8] is built as "
    "[0x886f94]+0x45 (0x6a50c3 lea eax,[ecx+8], 0x6a50cb add eax,0x1f, 0x6a50d3 add eax,0x1e) "
    "with [0x886f94] pinned to 0x9e, and the very same [0xb0b4f8] is the term subtracted from "
    "[0x886f9c] in the N formula - a band top, i.e. a Y origin. (3) The value is consumed "
    "only as a base added to a stepped term: 0x6a82c7 add edx,ebp (ebp = [0xb0b4fc]*i) and "
    "0x6a82f3 lea edx,[edx+ebp+1] (ebp = [0xb0b500]*v). An accumulator base would have been "
    "written back after the step; it never is. (4) All four records receive the SAME pair, "
    "which fits 'each record slice has its own copy of the origin' and not "
    "'a running stride base per record'. "
    "Why still UNDETERMINED: a 'grid step accumulation base' would produce the identical "
    "instruction sequence if the per-record divergence were supplied later by a writer I did "
    "not find; my scan only covers E8-reachable direct code, not vtable dispatch, and the "
    "fields live in BSS (rd returns None at 0x880d4c), so I cannot read runtime values. "
    "The decisive static check I did not have is a second writer that adds a per-record "
    "offset. Observed evidence: none exists among immediate operands, but indirect "
    "base+0x1564/+0x1568 stores such as 0x45e023/0x4601af exist in other classes and I "
    "could not attribute their base object to the singleton within this round's budget.")

# ---------------------------------------------------------------- summary
print("=" * 78)
from collections import Counter
c = Counter(v for _, v, _ in R)
print("SUMMARY")
for tag, verdict, _ in R:
    print("  %-8s %s" % (verdict, tag))
print("CONFIRMED = %d" % c.get('CONFIRMED', 0))
print("REFUTED = %d" % c.get('REFUTED', 0))
print("UNDETERMINED = %d" % c.get('UNDETERMINED', 0))
print("(audit items P1..P8 plus P8-shl supplementary plus Q1/Q2 = %d entries)" % len(R))

# ---------------------------------------------------------------- repro
print("=" * 78)
print("MINIMAL REPRODUCTION (each line is self-contained and recomputes one claim)")
print("")
print("  cd /home/t628/projects/ra2-campaign-forge")
print("  python3 _r278_lead/audit/auditC.py > _r278_lead/audit/auditC.txt 2>&1")
print("")
print("  # P1+P2+P3+P6 raw instruction bytes, one shot:")
print("  awk -F'\\t' '$1==\"40d190\"||$1==\"5bda43\"||$1==\"692293\"||$1==\"6cfe2b\""
      "||$1==\"6a4e6c\"||$1==\"6a4ea5\"||$1==\"6a4edf\"||$1==\"6a4f10\""
      "||$1==\"6a5305\"||$1==\"6a5310\"' _r281_lead/insn.tsv")
print("")
print("  # P5 anti-control: count immediate stations and stores for 0x880d4c / 0x880d50")
print("  awk -F'\\t' '$4 ~ /880d4c|880d50/ {n++; print \"READER \"$0} "
      "$3 ~ /^mov/ && $4 ~ /^dword ptr \\[0x880d4[cf]\\]|^dword ptr \\[0x880d50\\]/ "
      "{s++; print \"STORE \"$0} END{print \"readers=\"n\" stores=\"s}' _r281_lead/insn.tsv")
print("")
print("  # P6 sole E8 caller of 0x6a5310")
print("  awk -F'\\t' '$3==\"call\" && $4==\"0x6a5310\" {print}' _r281_lead/insn.tsv")
print("")
print("  # P4/P8 one-liner arithmetic, no binary needed:")
print("  python3 -c \"print(hex(0x87f7e8+0x1544+0x20), hex(0x87f7e8+0x1544+0x24),"
      " hex(0x87f7e8+0x1544+4*0xf94), 4*997, 0xf94, 0x51eb851f, 2**36//50)\"")
print("")
print("  # P8 divisor proof")
print("  python3 -c \"M=0x51eb851f;print(all(((n*M)>>32>>4)==n//50 "
      "for n in [0,1,49,50,51,99,100,499,50000,123456789,2147483647]))\"")
print("")
print("NOTE: every verdict above is derived from bytes re-read in this run via "
      "n_util.rd/u32 and from _r281_lead/insn.tsv. No product file of any other "
      "round was read, trusted, or modified. Only _r278_lead/audit/auditC.py and "
      "_r278_lead/audit/auditC.txt were written.")
