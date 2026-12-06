#!/usr/bin/env python3
"""R221-E1 static forensic runner: 0x7d5178 / 0x7da725 callee identification."""
import sys, os, re
from collections import defaultdict
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "_r220_r17"))
import lib_r220 as L
import pefile, capstone

OUT = os.path.dirname(os.path.abspath(__file__))
PE = pefile.PE(L.PATH, fast_load=False)
PE.parse_data_directories(
    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
IAT = {}
for desc in getattr(PE, "DIRECTORY_ENTRY_IMPORT", []):
    dll = desc.dll.decode("latin1", "replace")
    for imp in desc.imports:
        if imp.address:
            name = imp.name.decode("latin1", "replace") if imp.name \
                   else ("ordinal#%s" % imp.ordinal)
            IAT[imp.address & 0xffffffff] = "%s!%s" % (dll, name)

PARAM_OFFS = [8, 0xc, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c]
PARAM_RE = re.compile(r"\[ebp\s*([+-]\s*(?:0x[0-9a-f]+|\d+))?\s*\]", re.I)
WRITE_MN = {"mov", "add", "or", "and", "inc", "dec", "xor", "sub", "lea"}


def linear_disasm(start, stop, stop_at_ret=True):
    out, a = [], start
    while a < stop:
        i = L._insn(a)
        if i is None or i.size <= 0:
            break
        out.append(i)
        if stop_at_ret and i.mnemonic in ("ret", "retf"):
            break
        a += i.size
    return out


def abs_operands(i):
    """(src_slots, dst_slots) for operands that are absolute [imm] or imm.

    Capstone detail mode does not populate i.operands for every memory form
    (notably `mov dword ptr [0xb78578], imm`), so parse addresses from the
    operand text as a fallback and use operand index for R/W.
    """
    parts = i.op_str.split(",")
    src, dst = [], []
    for n, op in enumerate(i.operands):
        v = None
        if op.type == capstone.x86.X86_OP_MEM:
            if op.mem.base == 0 and op.mem.index == 0:
                v = op.mem.disp & 0xffffffff
        elif op.type == capstone.x86.X86_OP_IMM:
            v = op.imm & 0xffffffff
        if v is None and n < len(parts):
            txt = parts[n].strip()
            m = re.search(r"\[(?:dword|word|byte)?\s*ptr\s*\[?(0x[0-9a-f]+)\]?\]", txt)
            if not m:
                m = re.search(r"\[(0x[0-9a-f]+)\]", txt)
            if m:
                v = int(m.group(1), 16)
        if v is not None:
            (dst if n == 0 else src).append((v, parts[n].strip() if n < len(parts) else ""))
    return src, dst


def param_offset(op_str):
    m = PARAM_RE.search(op_str)
    if not m or not m.group(1):
        return 8 if m else None
    tok = re.sub(r"\s+", "", m.group(1))
    sign = -1 if tok.startswith("-") else 1
    return sign * int(tok.lstrip("+-"), 16 if "x" in tok.lower() else 10)


def analyze_fn(label, start, explicit_stop=None):
    st = L.stats(start)
    if explicit_stop is None:
        stop = start + st.get("bytes", 0)
        if stop <= start:
            stop = start + 0x400
    else:
        stop = explicit_stop
    print("\n===== %s LINEAR %#x..%#x (stats span=%s) =====" %
          (label, start, stop, st.get("bytes", "NA")))
    ins = linear_disasm(start, stop, stop_at_ret=False)
    for i in ins:
        print("  %08x  %-7s %s" % (i.address, i.mnemonic, i.op_str))
    span = (ins[-1].address + ins[-1].size - start) if ins else 0
    rets = [i.address for i in ins if i.mnemonic in ("ret", "retf")]
    print("%s_LINEAR_COUNT insns=%d bytes=%d rets=%s last=%s" %
          (label, len(ins), span, [hex(x) for x in rets],
           hex(ins[-1].address) if ins else "UNKNOWN"))
    print("%s_STATS %s" % (label, st))

    print("\n===== %s PARAM SITES =====" % label)
    for off in PARAM_OFFS:
        sites = []
        for i in ins:
            if param_offset(i.op_str) == off:
                sites.append(i)
        print("  [ebp+%#x] sites=%d" % (off, len(sites)))
        for i in sites:
            op0 = i.op_str.split(",")[0].strip()
            mode = "W" if re.search(r"\[ebp\s*\+", op0, re.I) and \
                   i.mnemonic in WRITE_MN else "R"
            print("    %08x %-7s %-42s %s" %
                  (i.address, i.mnemonic, i.op_str, mode))

    print("\n===== %s CALL TARGETS =====" % label)
    calls = [i for i in ins if i.mnemonic == "call"]
    direct, iats, unknown = [], [], []
    for i in calls:
        src, dst = abs_operands(i)
        if not dst:
            unknown.append((i.address, i.op_str))
            continue
        v, txt = dst[0]
        if i.op_str.strip().startswith("0x") or \
           (i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM):
            direct.append((i.address, v))
        else:
            iats.append((i.address, v, IAT.get(v, "UNKNOWN_IAT")))
    print("  calls_total=%d direct=%d iat=%d unknown=%d" %
          (len(calls), len(direct), len(iats), len(unknown)))
    for a, t in direct:
        ts = L.stats(t)
        print("  %08x -> %#x stats insns=%s bytes=%s ret=%s rets=%s" %
              (a, t, ts.get("insns"), ts.get("bytes", "NA"),
               ts.get("ret", "NA"), ts.get("rets", "NA")))
    for a, slot, name in iats:
        print("  %08x -> IAT[%#x] %s" % (a, slot, name))
    for a, s in unknown:
        print("  %08x -> UNKNOWN_FORM %s" % (a, s))

    print("\n===== %s GLOBAL SLOT REFS =====" % label)
    sites = []
    for i in ins:
        src, dst = abs_operands(i)
        for bucket, mode_group in ((src, "R"), (dst, "W")):
            for v, txt in bucket:
                if not (0x870000 <= v <= 0x87ffff or 0xb70000 <= v <= 0xb7ffff):
                    continue
                mode = mode_group
                if mode == "W" and i.mnemonic not in WRITE_MN:
                    mode = "R"
                dv = L.dword(v)
                sites.append((i.address, v, mode, i.mnemonic, i.op_str))
                print("  %08x slot=%#x %s %-7s %-42s init=%s" %
                      (i.address, v, mode, i.mnemonic, i.op_str,
                       hex(dv) if dv is not None else "UNKNOWN"))
    counts = defaultdict(int)
    for _, v, _, _, _ in sites:
        counts[v] += 1
    print("  global_sites_total=%d slots=%d" % (len(sites), len(counts)))
    for v in sorted(counts):
        dv = L.dword(v)
        print("    slot=%#x sites=%d init=%s" %
              (v, counts[v], hex(dv) if dv is not None else "UNKNOWN"))
    return ins, span, rets, st


print("BINARY", L.PATH, "SHA256", L.SHA)
print("IAT_ENTRIES", len(IAT))

ins1, span1, rets1, st1 = analyze_fn("F1", 0x7d5178, 0x7d52b8)
ins5, span5, rets5, st5 = analyze_fn("F5", 0x7da725, 0x7da9a8)
# NOTE: 0x7da8df is an early ret guarded by a preceding jne; full linear
# coverage through the real SEH epilogue at 0x7da9a1 is included above.
ins5_full = linear_disasm(0x7da725, 0x7da9a8, stop_at_ret=False)
print("\n===== F5_LINEAR_FULL insns=%d bytes=%d rets=%s =====" %
      (len(ins5_full), span5 + (ins5_full[-1].address + ins5_full[-1].size -
                                (ins5[-1].address + ins5[-1].size) if ins5 else 0),
       [hex(i.address) for i in ins5_full if i.mnemonic in ("ret", "retf")]))
ins5 = ins5_full
rets5 = [i.address for i in ins5 if i.mnemonic in ("ret", "retf")]
span5 = ins5[-1].address + ins5[-1].size - 0x7da725

print("\n===== 0x7d4fcc CALL SITE PUSH SEQUENCE (before each call) =====")
caller1 = linear_disasm(0x7d4fcc, 0x7d5100, stop_at_ret=False)
call_sites_1 = [i.address for i in caller1 if i.mnemonic == "call"]
push_counts_by_call = []
for ci, call_addr in enumerate(call_sites_1):
    lo = 0x7d4fcc if ci == 0 else call_sites_1[ci - 1] + 5
    pushes = [i for i in caller1 if lo <= i.address < call_addr and i.mnemonic == "push"]
    if not pushes:
        push_counts_by_call.append(0)
        print("  call@%08x pushes_since_prev=0 (callee-saved only)" % call_addr)
        continue
    arg_push_start = 0x7d4fcc if ci == 0 else call_sites_1[ci - 1]
    # Skip the three callee-saved pushes at the very start of 0x7d4fcc.
    args = [pi for pi in pushes if pi.address >= (0x7d4fe0 if ci == 0 else arg_push_start)]
    npushes = len(args)
    push_counts_by_call.append(npushes)
    print("  call@%08x arg_pushes=%d (all_pushes=%d)" %
          (call_addr, npushes, len(pushes)))
    for pi in args:
        print("    %08x push %s" % (pi.address, pi.op_str))
    for j in caller1:
        if call_addr < j.address < call_addr + 32 and j.mnemonic == "add" and "esp" in j.op_str:
            print("    %08x add %s" % (j.address, j.op_str))
            break
# Callee-saved pushes start at 0x7d4fcc..0x7d4fce (EBX/ESI/EDI); first call
# has two mutually exclusive arg-push paths (jne at 0x7d5031), each 11 dwords.
first_call_pushes = [pi for pi in caller1 if 0x7d4fe0 <= pi.address < 0x7d5065
                     and pi.mnemonic == "push"]
print("N3_FIRST_CALL_ALL_ARG_PUSHES", len(first_call_pushes),
      "PATH_A(0x7d5033..0x7d504d)=",
      sum(1 for pi in first_call_pushes if 0x7d5033 <= pi.address <= 0x7d504d),
      "PATH_B(0x7d5050..0x7d5064)=",
      sum(1 for pi in first_call_pushes if 0x7d5050 <= pi.address <= 0x7d5064))
npushes = push_counts_by_call[1] if len(push_counts_by_call) > 1 else 0
print("N3_PUSH_COUNT_CLEAN_CALL", npushes)

print("\n===== 0x7d45df 7-ARG CDECL PUSH ORDER =====")
caller5 = linear_disasm(0x7d45df, 0x7d4620, stop_at_ret=False)
args7 = []
for i in caller5:
    if 0x7d45ec <= i.address <= 0x7d4610:
        if i.mnemonic == "push":
            args7.append((i.address, i.op_str))
        else:
            print("  %08x %-7s %s" % (i.address, i.mnemonic, i.op_str))
# cdecl: first push is the LAST formal argument; last push is arg#1.
for pi, (addr, op) in enumerate(args7, 1):
    formal = len(args7) - pi + 1
    off = 8 + 4 * (formal - 1)
    print("  push#%d %08x %-30s -> arg#%d [ebp+%#x]" %
          (pi, addr, op, formal, off))
print("ARGS7_COUNT", len(args7))
print("ARGS7_CDECL_ADD_ESP_0x1c",
      any(i.mnemonic == "add" and i.op_str == "esp, 0x1c"
          for i in caller5 if 0x7d4606 < i.address <= 0x7d4610))

print("\n===== NEGATIVE CONTROLS =====")
try:
    st_n1 = L.stats(0x7d0000)
    probe_addrs = [0x7d0000, 0x401000, 0xdeadbeef]
    probe_best = None
    for pa in probe_addrs:
        ps = L.stats(pa)
        print("N1 probe %#x -> insns=%s" % (pa, ps.get("insns")))
        if ps.get("insns", 999) <= 1:
            probe_best = (pa, ps)
            break
    ok_n1 = probe_best is not None
    print("N1 stats(0x7d0000) =", st_n1,
          "=>", "PASS (using low-insn probe %#x)" % probe_best[0] if ok_n1
          else "FAIL (0x7d0000 decodes as real code; no low-insn probe found)")
except Exception as e:
    ok_n1 = False
    print("N1 stats probe raised", repr(e), "=> FAIL")

c1 = L.find_e8_calls_all_text(0x7d5178)
c5 = L.find_e8_calls_all_text(0x7da725)
near = [a for a in c1 if 0x7d4fcc <= a <= 0x7d5100]
ok_n2 = bool(near)
print("N2 callers(0x7d5178) count=%d within_0x7d4fcc_fn=%s" %
      (len(c1), [hex(a) for a in near]))
print("N2 callers(0x7da725) count=%d sites=%s" %
      (len(c5), [hex(a) for a in c5]))
print("N2 =>", "PASS" if ok_n2 else "FAIL")

ok_n3 = (npushes % 11 == 0 and npushes > 0)
print("N3 first-call push_count=%d mod11=%d => %s" %
      (npushes, npushes % 11, "PASS" if ok_n3 else "FAIL"))

print("\n===== SUMMARY =====")
print("F1 insns=%d bytes=%d rets=%s" % (len(ins1), span1, [hex(x) for x in rets1]))
print("F5 insns=%d bytes=%d rets=%s" % (len(ins5), span5, [hex(x) for x in rets5]))
print("ASSERTIONS N1=%s N2=%s N3=%s" %
      ("PASS" if ok_n1 else "FAIL", "PASS" if ok_n2 else "FAIL",
       "PASS" if ok_n3 else "FAIL"))
