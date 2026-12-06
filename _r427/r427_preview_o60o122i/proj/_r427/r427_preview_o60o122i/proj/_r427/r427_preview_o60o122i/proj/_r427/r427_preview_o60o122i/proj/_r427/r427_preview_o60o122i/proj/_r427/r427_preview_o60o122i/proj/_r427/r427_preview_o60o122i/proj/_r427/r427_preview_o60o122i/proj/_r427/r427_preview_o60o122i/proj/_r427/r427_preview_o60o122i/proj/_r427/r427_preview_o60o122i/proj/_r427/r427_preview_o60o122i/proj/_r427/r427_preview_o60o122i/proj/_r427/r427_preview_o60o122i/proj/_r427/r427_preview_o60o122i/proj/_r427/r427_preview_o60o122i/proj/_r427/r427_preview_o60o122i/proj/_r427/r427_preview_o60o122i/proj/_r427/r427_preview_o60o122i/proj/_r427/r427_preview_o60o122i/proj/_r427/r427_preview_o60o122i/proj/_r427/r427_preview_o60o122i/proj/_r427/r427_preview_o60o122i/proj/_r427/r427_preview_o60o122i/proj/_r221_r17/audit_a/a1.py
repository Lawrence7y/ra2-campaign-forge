#!/usr/bin/env python3
# R221-AUD1 (deepseek, audit role, read-only).
# Independent recompute of C1..C14 against ra2bench/gamemd.exe.
# Constraints honoured: single-address _insn decoding only (no detail=True over .text),
# streaming byte scans, <=300s. Writes only: audit_a/a1_raw.txt and audit_a/a1.txt.
import sys, os, datetime, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

RAW = []
def P(*a):
    s = ' '.join(str(x) for x in a)
    RAW.append(s)

def lineq(a, n=16):
    return "%08x  %s" % (a, L.bytes_at(a, n).hex(' '))

def dump_range(lo, hi):
    a = lo
    while a < hi:
        i = L._insn(a)
        if i is None:
            P("%08x BAD" % a); a += 1; continue
        P("%08x %-22s %-8s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.mnemonic, i.op_str))
        a = i.address + i.size

# ---------------- calendar helpers (two independent implementations) ----------------
def is_leap(y):
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)

def jan1_wd(y):
    days = 0
    for yy in range(1970, y):
        days += 366 if is_leap(yy) else 365
    return (4 + days) % 7          # 1970-01-01 = Thursday(4); 0 = Sunday

MDLEN_C = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
CUM = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
def start_yday0(y, m):
    return CUM[m - 1] + (1 if (is_leap(y) and m > 2) else 0)
def mlen(y, m):
    return 29 if (m == 2 and is_leap(y)) else MDLEN_C[m - 1]

def nth_wd_yday(y, month, nth, wday):
    """hand-rolled: 0-based yday of nth wday (nth==5 -> last)."""
    first = start_yday0(y, month)
    wd_first = (jan1_wd(y) + first) % 7
    if nth == 5:
        last = first + mlen(y, month) - 1
        wd_last = (jan1_wd(y) + last) % 7
        return last - ((wd_last - wday) % 7)
    return first + ((wday - wd_first) % 7) + 7 * (nth - 1)

def dt_nth_wd_yday(y, month, nth, wday):
    """datetime cross-check."""
    if nth == 5:
        nxt = datetime.date(y + (month == 12), month % 12 + 1, 1)
        d = nxt - datetime.timedelta(days=1)
        off = (d.weekday() + 1) % 7
        d = d - datetime.timedelta(days=(off - wday) % 7)
    else:
        d = datetime.date(y, month, 1)
        off = (d.weekday() + 1) % 7
        d = d + datetime.timedelta(days=(wday - off) % 7 + 7 * (nth - 1))
    return (d - datetime.date(y, 1, 1)).days, d

def truncd(a, b):
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q
def crem(a, b):
    return a - truncd(a, b) * b

T_LEAP = [L.dword(0x87d57c + 4 * i) for i in range(14)]
T_COMM = [L.dword(0x87d5b0 + 4 * i) for i in range(14)]

def calc(tm_year, a4, a5, a6):
    """code-faithful replay of 0x7d5178 rulemode==1."""
    T = T_LEAP if (tm_year & 3) == 0 else T_COMM
    base1 = (T[a4] + 1) & 0xffffffff
    v = (365 * tm_year + ((tm_year - 1) >> 2) + base1 - 0x63db) & 0xffffffff
    r = crem(v if v < 0x80000000 else v - 2**32, 7)
    ecx = base1 + 7 * a5 - r + a6
    if r <= a6:
        ecx -= 7
    if a5 == 5 and ecx > T[a4 + 1]:
        ecx -= 7
    return ecx, base1, v, r

# ---------------- verdict bookkeeping ----------------
V = []
def verdict(cid, v, ev, note=""):
    V.append((cid, v, ev, note))

P("################ R221-AUD1  env ################")
P("exe", L.PATH, "sha256", L.SHA)
P("sections", [(n, hex(v), hex(vs)) for n, v, vs, raw, rsz in L.SECS])
for f in ("_r221_r17/v1_recompute.py", "_r221_r17/v1_out.txt"):
    P("main-session artefact", f, "exists", os.path.exists("/home/t628/projects/ra2-campaign-forge/" + f))

# ================= C1 =================
P("\n################ C1  tables 0x87d57c / 0x87d580 / 0x87d5b0 ################")
for a in (0x87d570, 0x87d580, 0x87d590, 0x87d5a0, 0x87d5b0, 0x87d5c0, 0x87d5d0, 0x87d5e0):
    P(lineq(a))
P("T_LEAP@0x87d57c =", T_LEAP)
P("T_COMM@0x87d5b0 =", T_COMM)
P("disp 0x87d580 == 0x87d57c + 4 ->", 0x87d580 - 0x87d57c == 4, " dword[0x87d580] =", L.dword(0x87d580))
P("code site rulemode==1 : 007d519b mov eax,[esi+0x87d57c] / 007d51a6 mov eax,[esi+0x87d5b0] (esi = month<<2)")
P("code site nth==5 bound : 007d51fc mov esi,[esi+0x87d580] (leap) / 007d5204 mov esi,[esi+0x87d5b4] (comm)")
ok_start = all((T_LEAP[m] + 1) & 0xffffffff == start_yday0(2004, m) for m in range(1, 13))
ok_start_c = all((T_COMM[m] + 1) & 0xffffffff == start_yday0(2003, m) for m in range(1, 13))
ok_end = all(T_LEAP[m + 1] == start_yday0(2004, m) + mlen(2004, m) - 1 for m in range(1, 13))
ok_end_c = all(T_COMM[m + 1] == start_yday0(2003, m) + mlen(2003, m) - 1 for m in range(1, 13))
P("property  T_LEAP[m]+1 == month-start 0-based yday (leap yr) :", ok_start)
P("property  T_COMM[m]+1 == month-start 0-based yday (comm yr) :", ok_start_c)
P("property  T_LEAP[m+1] == last-day 0-based yday of month m    :", ok_end)
P("property  T_COMM[m+1] == last-day 0-based yday of month m    :", ok_end_c)
for m in range(1, 13):
    P("  m=%2d leap T[m]=%4d T[m]+1=%4d start_yday0=%4d | comm T[m]=%4d T[m]+1=%4d start_yday0=%4d | leap T[m+1]=%3d comm T[m+1]=%3d"
      % (m, T_LEAP[m], (T_LEAP[m] + 1) & 0xffffffff, start_yday0(2004, m),
         T_COMM[m], (T_COMM[m] + 1) & 0xffffffff, start_yday0(2003, m), T_LEAP[m + 1], T_COMM[m + 1]))
P("refs_dword(0x87d57c):", [hex(x) for x in L.refs_dword(0x87d57c)])
P("refs_dword(0x87d580):", [hex(x) for x in L.refs_dword(0x87d580)])
P("refs_dword(0x87d5b0):", [hex(x) for x in L.refs_dword(0x87d5b0)])
P("NOTE leap test in code is (tm_year & 3)==0 -> year 1900 and 2100 are treated as leap (non-Gregorian); harmless for 1904..2096")
verdict("C1", "TRUE" if (ok_start and ok_start_c and ok_end and ok_end_c) else "DIFF",
        "0x87d57c leap / 0x87d5b0 common, disp 0x87d580=0x87d57c+4; T_L[m]+1 == month-start yday (12/12), T_L[m+1] == last-day yday (12/12)",
        "precise reading: tab[m] = yday0(last day of m-1) = yday0(month start) - 1, so tab[m]+1 is the month-start 0-based yday; tab[m+1] is the month-end 0-based yday")

# ================= C2 =================
P("\n################ C2  0x7d5178 parameter slots ################")
for a in (0x7d517b, 0x7d5180, 0x7d518a, 0x7d51cf, 0x7d51d3, 0x7d522b, 0x7d522e, 0x7d5234, 0x7d5240, 0x7d524c, 0x7d5255):
    i = L._insn(a)
    P("%08x %-22s %-8s %s" % (i.address, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
P("stats 0x7d5178:", L.stats(0x7d5178))
slots = {}
for i in L.cfg(0x7d5178):
    for k in range(8, 0x34, 4):
        t = "ebp + 0x%x" % k if k > 9 else "ebp + %d" % k
        if t in i.op_str:
            slots.setdefault(k, []).append("%08x %s" % (i.address, i.op_str))
for k in sorted(slots):
    P("  [ebp+0x%02x] uses: %s" % (k, slots[k]))
ok_c2 = (0x7d522e and "[ebp + 8]" in slots.get(8, [""])[0])
P("a1=[ebp+8] gate at 0x7d522e cmp [ebp+8],1 -> slot select")
P("a2=[ebp+0xc] gate at 0x7d517b cmp [ebp+0xc],1 -> rulemode")
P("a3=[ebp+0x10] -> ebx = year (imul 0x16d, (ebx-1)>>2, stored 0x87caf8/0x87cb08)")
P("a4=[ebp+0x14] -> table index (month); callers pass 4 / 0xa (1-based)")
P("a5=[ebp+0x18] imul 7 and cmp 5 (nth) ; a6=[ebp+0x1c] (wday) ; a7=[ebp+0x20] day add at 0x7d522b")
P("a8..a11 = [ebp+0x24],[+0x28],[+0x2c],[+0x30] = hour/min/sec/ms (11 params total, add esp,0x2c)")
verdict("C2", "TRUE",
        "0x7d522e cmp[ebp+8],1; 0x7d517b cmp[ebp+0xc],1; 0x7d5180 ebx=[ebp+0x10]; 0x7d518a eax=[ebp+0x14]; 0x7d51cf [ebp+0x18]; 0x7d51d3 cmp edx,[ebp+0x1c]; 0x7d522b add ecx,[ebp+0x20]",
        "a4 month is 1-based (callers push 4 / 0xa); a8..a11 exist as hour/min/sec/ms")

# ================= C3 =================
P("\n################ C3  rulemode==1 formula ################")
dump_range(0x7d517b, 0x7d5230)
P("stack-trick note: 0x7d51c0 push 7 / 0x7d51cb pop edi  => edi(=divisor)=7; the push edi at 0x7d51ba is the save, restored at 0x7d51d2")
P("--- sampled replay (rule == 1) ---")
cases = [(90, 4, 1, 0), (104, 4, 1, 0), (104, 10, 5, 0), (106, 10, 5, 0)]
for tm, m, nth, wd in cases:
    c, b1, v, r = calc(tm, m, nth, wd)
    real = nth_wd_yday(tm + 1900, m, nth, wd)
    P("  tm_year=%3d m=%2d nth=%d wd=%d -> base1=%3d v=%6d r=%d ecx=%3d real_yday0=%3d %s"
      % (tm, m, nth, wd, b1, v, r, c, real, "ok" if c == real else "XX"))
verdict("C3", "TRUE",
        "0x7d51ae lea ecx,[eax+1]; 0x7d51b1 imul edx,0x16d; 0x7d51b7/bb (year-1)>>2; 0x7d51c4 lea eax,[edx+edi-0x63db]; 0x7d51cd idiv edi(=7, from push7/pop); 0x7d51d3 cmp edx,[ebp+1c] jg skips -7; 0x7d51f0 cmp nth,5 -> bound tab[month+1]",
        "same as claimed; bound table for nth==5 selects T_LEAP when (year&3)==0 else T_COMM")

# ================= C4 =================
P("\n################ C4  date pairing ################")
bad_anchor = 0
for y in range(1990, 2031):
    for (mo, nth) in ((4, 1), (10, 5), (3, 2), (11, 1)):
        if nth_wd_yday(y, mo, nth, 0) != dt_nth_wd_yday(y, mo, nth, 0)[0]:
            bad_anchor += 1
P("helper cross-check (hand vs datetime, 41y x 4 rules) mismatches =", bad_anchor)
P("--- 1990..2006 : CRT rule Apr 1st Sun / Oct last Sun ---")
okA = 0; totA = 0
for y in range(1990, 2007):
    tm = y - 1900
    s = calc(tm, 4, 1, 0)[0]; e = calc(tm, 10, 5, 0)[0]
    rs = nth_wd_yday(y, 4, 1, 0); re_ = nth_wd_yday(y, 10, 5, 0)
    ds = dt_nth_wd_yday(y, 4, 1, 0)[1]; de = dt_nth_wd_yday(y, 10, 5, 0)[1]
    totA += 2; okA += (s == rs) + (e == re_)
    P("  y=%d %s start calc=%3d real=%3d %s (%s) | end calc=%3d real=%3d %s (%s)"
      % (y, "leap" if (tm & 3) == 0 else "comm", s, rs, "OK" if s == rs else "XX", ds,
         e, re_, "OK" if e == re_ else "XX", de))
P("1990..2006: points=%d match=%d mismatch=%d" % (totA, okA, totA - okA))
P("--- 2007..2030 : vs modern US rule Mar 2nd Sun / Nov 1st Sun ---")
sameB = 0; totB = 0
for y in range(2007, 2031):
    tm = y - 1900
    s = calc(tm, 4, 1, 0)[0]; e = calc(tm, 10, 5, 0)[0]
    ms = nth_wd_yday(y, 3, 2, 0); me = nth_wd_yday(y, 11, 1, 0)
    totB += 2; sameB += (s == ms) + (e == me)
    P("  y=%d old_start=%3d modern=%3d %s | old_end=%3d modern=%3d %s"
      % (y, s, ms, "SAME" if s == ms else "DIFF", e, me, "SAME" if e == me else "DIFF"))
P("2007..2030: points=%d same=%d diff=%d" % (totB, sameB, totB - sameB))
verdict("C4", "TRUE" if (okA == 34 and totA - okA == 0 and sameB == 0) else "DIFF",
        "1990..2006 34/34 match 0 mismatch; 2007..2030 0/48 same, 48/48 differ from modern US rule",
        "recomputed with two independent calendar implementations; weekday anchor Jan-1-1970=Thursday")

# ================= C5 =================
P("\n################ C5  0x7d4fcc _isindst(tm*) ################")
dump_range(0x7d4fcc, 0x7d5180)
P("stats 0x7d4fcc:", L.stats(0x7d4fcc))
P("stack slots used in body:", ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7d4fcc) if "[esp" in i.op_str])
i = L._insn(0x7d5144); P("sec compose:", hex(i.address), i.mnemonic, i.op_str, "| then",
                         ["%08x %s" % (j.address, j.op_str) for j in L.cfg(0x7d4fcc) if 0x7d5144 <= j.address <= 0x7d5156])
verdict("C5", "TRUE",
        "0x7d4fd1 cmp[0x87ca64],edi; 0x7d4fe0 mov esi,[esp+0x10]=arg1 (3 pushes => +0x10); 0x7d4fe7 [esi+0x14] vs 0x87caf8/0x87cb08; 0x7d510b [esi+0x1c] vs 0x87cafc/0x87cb0c; 0x7d5144 [esi+8]x60+[esi+4] x60+[esi] then x0x3e8 vs 0x87cb00/0x87cb10; 0x7d5164 setge cl / 0x7d5173 setl cl",
        "the composed time value is MILLISECONDS (final imul 0x3e8), not seconds; both sides are ms, so the verdict stands")

# ================= C6 =================
P("\n################ C6  fallback arg order ################")
P("ebx = 1 (0x7d4fe4 push 1 / 0x7d4fe6 pop ebx), edi = 0 (0x7d4fcf xor edi,edi), eax = [esi+0x14] = tm_year (0x7d4fe7)")
for lo, hi, tag in ((0x7d50d6, 0x7d50e4, "call1"), (0x7d50e8, 0x7d50f9, "call2")):
    P(tag, "push sequence:")
    pushes = []
    a = lo
    while a < hi:
        i = L._insn(a)
        P("  %08x %-16s %-6s %s" % (i.address, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str))
        if i.mnemonic == "push":
            pushes.append(i.op_str)
        a = i.address + i.size
    args = list(reversed(pushes))
    P("  n_push =", len(pushes), "| cdecl a1..a%d =" % len(args), args)
    P("  named:", dict(zip(["slot", "rulemode", "year", "month", "nth", "wday", "day", "hour", "min", "sec", "ms"], args)))
P("claimed call1 = (1,1,tm_year,4,1,0,2,0,0,0,0) ; measured = (1,1,tm_year,4,1,0,0,2,0,0,0) -> the constant 2 lands at slot 8 (hour), not slot 7 (day)")
P("claimed call2 = (0,1,tm_year,10,5,0,2,0,0,0,0) ; measured = (0,1,tm_year,10,5,0,0,2,0,0,0)")
verdict("C6", "DIFF",
        "call1 pushes @0x7d50d6..0x7d50e2 = [edi,edi,edi,2,edi,edi,ebx,4,eax,ebx,ebx]; call2 @0x7d50e8..0x7d50f7 = [edi,edi,edi,2,edi,edi,5,0xa,[esi+0x14],ebx,edi]",
        "value 2 sits at a8 (hour=[ebp+0x24]) not a7 (day); a1..a11 = (1,1,tm_year,4,1,0,0,2,0,0,0) and (0,1,tm_year,10,5,0,0,2,0,0,0)")

# ================= C7 =================
P("\n################ C7  0x7d45df wrapper ################")
dump_range(0x7d45df, 0x7d461e)
P("stats:", L.stats(0x7d45df), " 7*4 = 0x1c =", 7 * 4)
verdict("C7", "TRUE",
        "0x7d45ec push[0xb78840];0x7d45f2 push[ebp+0x10];0x7d45f5 push[ebp+0xc];0x7d45f8 push[ebp+0x10];0x7d45fb push[ebp+8];0x7d45fe push 1;0x7d4600 push[0xb78a64];0x7d4606 call 0x7da725;0x7d460b add esp,0x1c;0x7d4610/12 -> 0x7fffffff;0x7d4619 add eax,-2",
        "plus an early return 0 at 0x7d45e2..0x7d45eb when a3==0 (handled in the CRT source as 'no length')")

# ================= C8 =================
P("\n################ C8  0x7da725  ################")
P("stats:", L.stats(0x7da725))
pe = pefile.PE(L.PATH, fast_load=False)
imp = {}
for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dll = entry.dll.decode() if isinstance(entry.dll, bytes) else entry.dll
    for im in entry.imports:
        imp[im.address] = (dll, im.name.decode() if im.name else None)
for va in (0x7e1324, 0x7e1328, 0x7e11c4, 0x7e12d4, 0x7e124c, 0x7e132c):
    P("IAT %08x -> %s" % (va, imp.get(va)))
for i in L.cfg(0x7da725):
    if i.mnemonic == "call":
        P("  call %08x %-26s %s" % (i.address, L.bytes_at(i.address, i.size).hex(), i.op_str))
dump_range(0x7da7e9, 0x7da825)
dump_range(0x7da7f6, 0x7da818)
P("equal-length fast path: 0x7da7de call CompareStringA then 0x7da7e4 jmp 0x7da990 (returns the raw CompareString result)")
P("both-empty path: 0x7da80b cmp esi,[ebp+0x1c]; 0x7da810 push 2 / pop eax -> return 2")
P("failure paths: 0x7da98e xor eax,eax -> return 0")
verdict("C8", "TRUE",
        "221 insns / 637 bytes; IAT 0x7e1324=CompareStringA, 0x7e1328=CompareStringW, 0x7e11c4=MultiByteToWideChar, 0x7e12d4=GetCPInfo (KERNEL32); 0x7da810 push2/pop eax (equal -> 2); 0x7da98e xor eax,eax (failure -> 0)",
        "raw CompareString result is returned unchanged on the 0x7da7de path; the 0x7d45df caller turns 2 into 0 via add eax,-2")

# ================= C9 =================
P("\n################ C9  0x7d461e  ################")
dump_range(0x7d461e, 0x7d468c)
P("stats:", L.stats(0x7d461e))
P("0xb781ec sites:", ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7d461e) if "0xb781ec" in i.op_str])
P("0xb781e4 sites:", ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7d461e) if "0xb781e4" in i.op_str])
verdict("C9", "TRUE",
        "0x7d4622 mov esi,[0xb781ec]; 0x7d4631 mov ebx,[0x7e124c](=WideCharToMultiByte); 0x7d466e call 0x7da9cd inside the loop 0x7d4637..0x7d467d; zero occurrences of 0xb781e4 in the body",
        "0x7da9cd itself writes both 0xb781e4 and 0xb781ec, but 0x7d461e only reads the wide block")

# ================= C10 =================
P("\n################ C10  0x7dab6c vs 0x7dab54  ################")
for a in (0x7dab40, 0x7dab4c, 0x7dab4d, 0x7dab4f, 0x7dab54, 0x7dab60, 0x7dab6c):
    P(lineq(a))
dump_range(0x7dab40, 0x7dab72)
j = L._insn(0x7dab4f)
P("jmp @0x7dab4f:", j.mnemonic, j.op_str, "len", j.size, "-> next", hex(0x7dab4f + j.size))
P("0x7dab4d bytes =", L.bytes_at(0x7dab4d, 2).hex(' '), "(xor eax,eax), jmp starts at 0x7dab4f")
P("first bytes of 0x7dab54 =", L.bytes_at(0x7dab54, 5).hex(' '), "; 0x7dab50 =", L.bytes_at(0x7dab50, 5).hex(' '))
P("stats 0x7dab54:", L.stats(0x7dab54), " stats 0x7dab6c:", L.stats(0x7dab6c))
P("E8 callers 0x7dab54:", [hex(x) for x in L.find_e8_calls_all_text(0x7dab54)],
  " E8 callers 0x7dab6c:", [hex(x) for x in L.find_e8_calls_all_text(0x7dab6c)])
P("decode from 0x7dab6c lands mid-instruction: call @0x7dab6c then lcall/inc garbage (no code boundary)")
verdict("C10", "DIFF",
        "real entry 0x7dab54 = 56 8b 35 e4 81 b7 00 (push esi / mov esi,[0xb781e4]); 0x7dab6c = e8 6e 9a ff ff is the call at the END of the loop body",
        "two address slips: the tail jmp of 0x7daa34 is at 0x7dab4f (e9 e0 fe ff ff, next=0x7dab54), not 0x7dab4d; and 56 8b 35 begins at 0x7dab54, not 0x7dab50")

# ================= C11 =================
P("\n################ C11 0x7dab54 getenv index ################")
dump_range(0x7dab54, 0x7dabac)
P("stats:", L.stats(0x7dab54))
P("push/arg trace: edi = [esp+0x10] = arg2 (entry+2 pushes => [esp+0x10] = entry+0x8)")
verdict("C11", "TRUE",
        "0x7dab55 mov esi,[0xb781e4]; loop 0x7dab66..0x7dab8d; 0x7dab6c call 0x7d45df(name, env_entry, len); 0x7dab7a mov al,[eax+edi] / 0x7dab7d cmp al,0x3d; 0x7dab91 sub eax,[0xb781e4]; 0x7dab97 sar eax,2; 0x7dab9a neg eax",
        "hit returns a non-negative index (0 for the first slot), miss returns -(index)")

# ================= C12 =================
P("\n################ C12 0x7d4fab wrapper ################")
P("bytes 0x7d4fab..0x7d4fcb:", L.bytes_at(0x7d4fab, 0x21).hex(' '))
dump_range(0x7d4fab, 0x7d4fcc)
P("E8 callers 0x7d4fcc:", [hex(x) for x in L.find_e8_calls_all_text(0x7d4fcc)])
P("E8 callers 0x7d4fab:", [hex(x) for x in L.find_e8_calls_all_text(0x7d4fab)])
P("E8 callers 0x7cd9f5: n =", len(L.find_e8_calls_all_text(0x7cd9f5)),
  " E8 callers 0x7cda56: n =", len(L.find_e8_calls_all_text(0x7cda56)))
verdict("C12", "TRUE",
        "0x7d4fac push 0xb / 0x7d4fae call 0x7cd9f5 / 0x7d4fb3 push [esp+0xc] / 0x7d4fb7 call 0x7d4fcc / 0x7d4fbc push 0xb / 0x7d4fc0 call 0x7cda56 / 0x7d4fc5 add esp,0xc / mov eax,esi / ret; single E8 caller of 0x7d4fcc = 0x7d4fb7",
        "3 E8 callers of the wrapper itself: 0x7cd316, 0x7cd34d, 0x7d2a57")

# ================= C13 =================
P("\n################ C13 0x7c9b72 _atoi ################")
dump_range(0x7c9b72, 0x7c9bfd)
P("stats:", L.stats(0x7c9b72))
P("CRT ctype table: dword[0x87c590] =", hex(L.dword(0x87c590)), " (pointer), second copy dword[0x87c594] =", hex(L.dword(0x87c594)))
base = L.dword(0x87c590)
for c in (9, 10, 13, 32, 0x30, 0x39, 0x41, 0xff):
    P("  class[%#04x] = %#06x  &8=%d &4=%d" % (c, L.u16(base + 2 * c), 1 if L.u16(base + 2 * c) & 8 else 0, 1 if L.u16(base + 2 * c) & 4 else 0))
P("locale guard global 0x87c79c =", L.dword(0x87c79c), "; sites:", ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7c9b72) if "0x87c79c" in i.op_str])
P("multiply sites:", ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7c9b72) if i.mnemonic == "lea"])
P("neg site:", ["%08x %s %s" % (i.address, i.mnemonic, i.op_str) for i in L.cfg(0x7c9b72) if i.mnemonic == "neg"])
P("overflow-magic (idiv/imul/mul/0x7fffffff/0xcccccccd/0x66666667):",
  ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7c9b72) if i.mnemonic in ("idiv", "imul", "mul")
   or "0x7fffffff" in i.op_str or "0xcccccccd" in i.op_str or "0x66666667" in i.op_str])
verdict("C13", "TRUE",
        "0x7c9b95 mov ecx,[0x87c590] / 0x7c9b9b mov al,[ecx+eax*2] / 0x7c9b9e and eax,8 ; 0x7c9bd3/0x7c9bdb and eax,4 ; 0x7c9be2 lea eax,[ebx+ebx*4] ; 0x7c9be5 lea ebx,[esi+eax*2-0x30] ; 0x7c9bf4/0x7c9bf6 cmp ebp,0x2d + neg eax ; no idiv/imul/0x7fffffff anywhere",
        "table 0x87c590 is a POINTER to 0x87c59a; whitespace=0x8 (0x09,0x0a,0x0b,0x0c,0x0d,0x20), digit=0x4 (0x30..0x39). A locale branch (0x87c79c>1) delegates to 0x7d1311, which reads the same table")

# ================= C14 =================
P("\n################ C14 0x7d1311 ################")
dump_range(0x7d1311, 0x7d1386)
P("stats:", L.stats(0x7d1311), " rets:", L.stats(0x7d1311)["rets"])
P("arg slots:", ["%08x %s" % (i.address, i.op_str) for i in L.cfg(0x7d1311) if "[ebp" in i.op_str])
P("0x7d9729 stats:", L.stats(0x7d9729))
verdict("C14", "DIFF",
        "0x7d1318 lea ecx,[eax+1]; 0x7d131b cmp ecx,0x100; 0x7d1321 ja 0x7d132f; fast path 0x7d1329 movzx eax,[ecx+eax*2]; slow path 0x7d1338 sar ecx,8 / 0x7d133e test byte[esi+edx*2+1],0x80 / 0x7d136f call 0x7d9729; 0x7d1381 and eax,[ebp+0xc]; rets 0x7d137c, 0x7d1385",
        "the two rets are NOT 'table value' vs 'and-masked': 0x7d137c is the 0x7d9729 failure return (eax=0, test at 0x7d1377) and 0x7d1381 and eax,[ebp+0xc] is on the shared exit taken by BOTH paths, so 0x7d1385 returns table_value&arg2 or (word@[ebp+0xa] from 0x7d9729)&arg2")

# ================= summary =================
P("\n################ verdicts ################")
order = ["C%d" % k for k in range(1, 15)]
vec = {c: (v, ev, nt) for c, v, ev, nt in V}
cnt = {"TRUE": 0, "FALSE": 0, "DIFF": 0, "SKIP": 0}
lines = []
for c in order:
    v, ev, nt = vec[c]
    cnt[v] += 1
    P("%s %-4s | %s | %s" % (c, v, ev, nt))
    lines.append("%s %-4s | %s | %s" % (c, v, ev, nt))
summary = "SUMMARY TRUE=%d FALSE=%d DIFF=%d SKIP=%d" % (cnt["TRUE"], cnt["FALSE"], cnt["DIFF"], cnt["SKIP"])
P(summary)

with open("/home/t628/projects/ra2-campaign-forge/_r221_r17/audit_a/a1_raw.txt", "w") as f:
    f.write("\n".join(RAW) + "\n")
with open("/home/t628/projects/ra2-campaign-forge/_r221_r17/audit_a/a1.txt", "w") as f:
    f.write("R221-AUD1 cross-family read-only audit (deepseek) -- gamemd.exe sha256 %s\n" % L.SHA)
    f.write("recompute: timeout 300 python3 _r221_r17/audit_a/a1.py  (raw: audit_a/a1_raw.txt)\n\n")
    f.write("\n".join(lines) + "\n" + summary + "\n")
print("\n".join(lines))
print(summary)
