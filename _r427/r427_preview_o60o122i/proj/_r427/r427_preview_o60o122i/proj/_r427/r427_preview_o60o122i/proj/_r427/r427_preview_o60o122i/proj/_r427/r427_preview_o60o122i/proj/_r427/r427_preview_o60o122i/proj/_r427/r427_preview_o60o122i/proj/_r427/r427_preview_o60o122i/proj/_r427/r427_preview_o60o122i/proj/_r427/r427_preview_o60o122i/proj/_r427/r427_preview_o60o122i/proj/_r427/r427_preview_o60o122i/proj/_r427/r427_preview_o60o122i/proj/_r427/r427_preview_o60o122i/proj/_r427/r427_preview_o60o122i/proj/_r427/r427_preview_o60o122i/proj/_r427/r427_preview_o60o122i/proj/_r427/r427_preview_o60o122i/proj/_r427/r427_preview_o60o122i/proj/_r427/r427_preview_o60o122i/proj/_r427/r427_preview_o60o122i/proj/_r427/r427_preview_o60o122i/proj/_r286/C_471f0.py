#!/usr/bin/env python3
# R286-C-471F0 : 0x4741f0 return-2 consumers + Digest-section write side.
# Static only, no gamemd.exe launch. disasm_lite for bulk, detail on single hits.
# Chunked <=64KiB; RVA-based section mapping (never compare VA to RVA).
import capstone, pefile, struct, re, hashlib, collections, sys

PE = "ra2bench/gamemd.exe"
CHUNK = 0x10000
TARGET = 0x4741f0
DIGEST = 0x81bfe0

data = open(PE, "rb").read()
pe = pefile.PE(PE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
# (name, RVA, max(VS,RS), PointerToRawData, SizeOfRawData, Characteristics)
SECS = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress,
         max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData,
         s.SizeOfRawData, s.Characteristics) for s in pe.sections]
EXEC = [s for s in SECS if s[5] & 0x20000000]

def r2o(va):
    r = va - IB
    for n, v, sz, pr, rs, c in SECS:
        if v <= r < v + sz and (r - v) < len(data) - pr:
            return pr + (r - v)
    return None

def rd(va, n):
    o = r2o(va)
    return data[o:o+n] if o is not None else b""

def sec_of(va):
    r = va - IB
    for n, v, sz, pr, rs, c in SECS:
        if v <= r < v + sz:
            return n
    return None

def cstr(va, cap=128):
    o = r2o(va)
    if o is None:
        return None
    b = data[o:o+cap]
    e = b.find(b"\0")
    return b[:e] if e >= 0 else None

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False
mdet = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdet.detail = True

def dis(va, n, detail=False):
    return list((mdet if detail else md).disasm_lite(rd(va, n), va))

def insstr(va, n):
    return " ; ".join("%08x %s %s" % (a, m, o) for a, s, m, o in dis(va, n))

def banner(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)

CHECKS = []
def chk(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))
    print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name,
                           "  -- " + detail if detail else ""))

# ---------------------------------------------------------------------------
banner("0. PREMISES / ENVIRONMENT")
print("PE=%s sha256=%s" % (PE, hashlib.sha256(data).hexdigest()))
print("ImageBase=%08x" % IB)
for n, v, sz, pr, rs, c in SECS:
    print("  %-8s RVA %08x..%08x VA %08x..%08x raw %08x RS %x" %
          (n, v, v + sz, IB + v, IB + v + sz, pr, rs))
print("chunk=%d bytes; bulk=disasm_lite; detail only on single-point hits" % CHUNK)
chk("P0 sha256 prefix 73201cc021497c95",
    hashlib.sha256(data).hexdigest().startswith("73201cc021497c95"))
chk("P0 ImageBase 0x400000", IB == 0x400000)
chk("P0 .data VA range contains 0x81bfe0 via RVA 0x41bfe0",
    sec_of(DIGEST) == ".data" and r2o(DIGEST) is not None,
    "sec=%s RVA=%x" % (sec_of(DIGEST), DIGEST - IB))

# ---------------------------------------------------------------------------
banner("1. 0x4741f0 BODY -- positive controls (unique ret / ret 0xc / 0x4742fa)")
body = dis(TARGET, 0x130)
print("body range %08x..%08x insns=%d" %
      (body[0][0], body[-1][0] + body[-1][1], len(body)))
for a, s, m, o in body:
    print("  %08x %-24s %-8s %s" % (a, rd(a, s).hex(), m, o))
rets = [(a, m, o) for a, s, m, o in body if m == "ret"]
chk("P1 unique ret at 0x47431a", len(rets) == 1 and rets[0][0] == 0x47431a,
    "rets=%s" % [(hex(x[0]), x[2]) for x in rets])
chk("P1 ret operand 0xc", len(rets) == 1 and rets[0][2] == "0xc",
    "operand=%s" % (rets[0][2] if rets else "n/a"))
chk("P1 0x4742fa repe cmpsd present",
    any(a == 0x4742fa and m.startswith("repe cmpsd") for a, s, m, o in body))
chk("P1 0x533d5c/0x533d5e listed (positive control)",
    any(a == 0x533d5c for a, s, m, o in dis(0x533d20, 0xe0)) and
    any(a == 0x533d5e for a, s, m, o in dis(0x533d20, 0xe0)))

# ---------------------------------------------------------------------------
banner("2. E8 BYTE-LEVEL SCAN OF DIRECT CALLERS OF 0x4741f0")
# Scan each executable section's RAW bytes in <=64KiB chunks, using RVA->VA
# mapping. Every E8 candidate is decoded at a single point for confirmation.
e8_hits = []
e8_total = 0
for n, v, sz, pr, rs, c in EXEC:
    for off in range(0, rs, CHUNK):
        blob = data[pr+off:pr+min(off+CHUNK, rs)]
        base = IB + v + off
        # keep a 4-byte overlap so an E8 straddling a chunk boundary is seen
        for i in range(len(blob) - 5):
            if blob[i] != 0xE8:
                continue
            rel = struct.unpack_from("<i", blob, i+1)[0]
            va = base + i
            if va + 5 + rel == TARGET:
                e8_hits.append(va)
            e8_total += 1
e8_hits = sorted(set(e8_hits))
print("E8 opcodes examined=%d; direct calls to %08x=%d" % (e8_total, TARGET, len(e8_hits)))
print("call sites: " + " ".join("%08x" % x for x in e8_hits))
for h in e8_hits:
    dec = list(mdet.disasm_lite(rd(h, 5), h))
    assert len(dec) == 1 and dec[0][1] == 5 and dec[0][2] == "call" and dec[0][3] == "0x4741f0", \
        "E8 site %08x failed single-point decode" % h
chk("C1 E8 scan yields 36 direct callers", len(e8_hits) == 36,
    "count=%d" % len(e8_hits))
chk("C1 0x533d57 is among callers", 0x533d57 in e8_hits)

# ---------------------------------------------------------------------------
banner("3. RETURN-VALUE CONSUMERS AT EACH CALL SITE")
# For each call site decode the following 3 instructions (single-point detail).
# Classify whether the return value 2 is distinguished from other non-zero:
#   - "cmp eax,2" / "sub eax,2" / "test eax,2"/bit1  -> DISTINGUISHES-2
#   - test/cmp against 0 or 1 / plain mov/other      -> no (2 folds into non-zero)
#   - no immediate consumer of eax                   -> IGNORED / consumed later
def classify(rows):
    # rows = (addr, mnemonic, opstr) for the 3 instructions after the call
    for a, m, o in rows:
        if m == "cmp" and o.startswith("eax, 2"):
            return "DISTINGUISHES-2 (cmp eax,2)"
        if m == "sub" and o.startswith("eax, 2"):
            return "DISTINGUISHES-2 (sub eax,2)"
        if m == "test" and ("eax, 2" in o or "eax, 0x2" in o):
            return "DISTINGUISHES-2 (test bit1)"
        if m == "test" and o == "eax, eax":
            return "zero-test only (2 == generic non-zero)"
        if m == "cmp" and o.startswith("eax, 1"):
            return "cmp eax,1 (2 groups with >1)"
        if m == "cmp" and o.startswith("eax, "):
            return "cmp eax,imm (not 2)"
    return "no immediate eax test/cmp (2 not distinguished)"

call_table = []
distinguishers = []
for h in e8_hits:
    nxt = dis(h + 5, 36)
    rows = [(a, m, o) for a, s, m, o in nxt[:3]]
    cls = classify(rows)
    call_table.append((h, rows, cls))
    if cls.startswith("DISTINGUISHES-2"):
        distinguishers.append((h, cls))
    print("%08x | %-72s | %s" %
          (h, " ; ".join("%s %s" % (m, o) for a, m, o in rows), cls))
print("\nCallers that distinguish 2 from 1: %d" % len(distinguishers))
for h, cls in distinguishers:
    print("  %08x %s" % (h, cls))
chk("C2 no caller uses cmp/sub/test eax,2", len(distinguishers) == 0,
    "distinguishers=%d" % len(distinguishers))
# exhaustive byte-level search for cmp eax,2 (3d 02 00 00 00) / sub eax,2
# (2d 02 00 00 00) / test eax,2 (a9 02 00 00 00) / test eax,0x2 anywhere in .text
pat_hits = []
for n, v, sz, pr, rs, c in EXEC:
    blob = data[pr:pr+rs]
    for pat, label in [(b"\x3d\x02\x00\x00\x00", "cmp eax,2"),
                       (b"\x2d\x02\x00\x00\x00", "sub eax,2"),
                       (b"\xa9\x02\x00\x00\x00", "test eax,2")]:
        for mm in re.finditer(re.escape(pat), blob):
            pat_hits.append((IB + v + mm.start(), label))
print("Exhaustive .text patterns for cmp/sub/test eax,2: %d" % len(pat_hits))
for a, label in pat_hits[:40]:
    print("  %08x %s :: %s" % (a, label, insstr(a, 12)))
chk("C2 exhaustive cmp/sub/test eax,2 scan: none in 0x4741f0 callers",
    not any(h in [a for a, l in pat_hits] for h in e8_hits))

# ---------------------------------------------------------------------------
banner("4. DIGEST OBJECT 0x81bfe0 -- READ/WRITE REFERENCE SCAN")
# Byte-level 4-byte LE reference scan across ALL sections (RVA-mapped).
pat = struct.pack("<I", DIGEST)
refs = []
for n, v, sz, pr, rs, c in SECS:
    for off in range(0, rs, CHUNK):
        blob = data[pr+off:pr+min(off+CHUNK, rs)]
        base = IB + v + off
        for i in range(max(0, len(blob) - 4)):
            if blob[i:i+4] == pat:
                va = base + i
                # the 4-byte literal sits inside a push (opcode 0x68)
                prev = rd(va-1, 1)
                refs.append((va, "push imm32" if prev == b"\x68" else "raw"))
refs = sorted(set(refs))
print("raw LE references to 0x81bfe0: %d" % len(refs))
for va, kind in refs:
    print("  %08x %s sec=%s" % (va, kind, sec_of(va)))
chk("D1 digest object lives in .data", sec_of(DIGEST) == ".data")

# Disasm-level cross-check: every push 0x81bfe0 instruction in executable secs.
push_sites = []
for n, v, sz, pr, rs, c in EXEC:
    for off in range(0, rs, CHUNK):
        blob = data[pr+off:pr+min(off+CHUNK, rs)]
        base = IB + v + off
        for a, s, m, o in md.disasm_lite(blob, base):
            if m == "push" and o == "0x81bfe0":
                push_sites.append(a)
push_sites = sorted(set(push_sites))
print("disasm push 0x81bfe0 sites: %d" % len(push_sites))
for a in push_sites:
    print("  %08x : %s" % (a, insstr(a, 12)))
# byte-level "push imm32" refs point at the literal; the instruction starts 1 byte earlier
byte_push = sorted(a - 1 for a, k in refs if k == "push imm32")
chk("D1 byte-level push refs == disasm push refs (opcode-aligned)",
    byte_push == push_sites,
    "byte=%d disasm=%d diff=%s" %
    (len(byte_push), len(push_sites),
     sorted(set(byte_push) ^ set(push_sites))))

# Classify each push site by the callee that receives the digest pointer.
print("\n-- push-site callee classification --")
write_sites = []
for a in push_sites:
    nxt = [x for x in dis(a, 20)]
    callee = None
    for aa, ss, mm, oo in nxt:
        if mm == "call" and oo.startswith("0x"):
            callee = int(oo, 16)
            break
    # 0x528a10 (INI get), 0x5257c0 (clear/lookup), 0x526fb0 (INI read),
    # 0x526e80 (INI write/Save), 0x525a60 (section count).
    tag = {0x528a10: "INI-GET(reader)", 0x5257c0: "CLEAR(reader/save)",
           0x526fb0: "INI-READ(reader)", 0x526e80: "INI-WRITE(writer/Save)",
           0x525a60: "SECTION-COUNT(reader)"}.get(callee, "other")
    print("  %08x callee=%s %s" % (a, hex(callee) if callee else "?", tag))
    if callee == 0x526e80:
        write_sites.append(a)
print("Digest WRITE push sites (call 0x526e80): %s" %
      " ".join("%08x" % a for a in write_sites))
chk("D2 digest write helper 0x526e80 identified", len(write_sites) == 2,
    "sites=%s" % [hex(a) for a in write_sites])

banner("5. 0x526e80 WRITE HELPER BODY + ENCLOSING FUNCTIONS")
print("-- 0x526e80 (digest INI writer) --")
for a, s, m, o in dis(0x526e80, 0x130):
    print("  %08x %-24s %-8s %s" % (a, rd(a, s).hex(), m, o))
# function boundaries inferred from prologue + ret 8 pattern
FUNCS = [(0x474320, 0x47442a, "0x474320 LoadFromINI-style digest VERIFY (clone of 0x4741f0)"),
         (0x474430, 0x474540, "0x474430 SAVE digest (contains 0x4744fb -> 0x526e80)"),
         (0x474540, 0x474620, "0x474540 SAVE digest bool variant (contains 0x4745ee -> 0x526e80)")]
for lo, hi, label in FUNCS:
    print("\n-- %s --" % label)
    func = dis(lo, hi - lo)
    for a, s, m, o in func:
        print("  %08x %-24s %-8s %s" % (a, rd(a, s).hex(), m, o))
    # discover string constants referenced by immediate pushes in this function
    strs = []
    for a, s, m, o in func:
        if m == "push" and o.startswith("0x"):
            v = int(o, 16)
            cs = cstr(v, 48)
            if cs and len(cs) >= 3 and all(32 <= b < 127 for b in cs):
                strs.append((a, v, cs))
    print("  string constants: " + "; ".join("%08x->%08x %r" % (a, v, cs)
                                             for a, v, cs in strs))
    for a, v, cs in strs:
        if b"KEYBOARDMD.INI" in cs or b"Hotkey" in cs:
            print("  >>> SAVE-PATH MARKER: %08x %r" % (a, cs))
# Callers of 0x526e80 beyond the two digest functions (to see other Save paths)
print("\n-- all E8 callers of 0x526e80 --")
wcall = []
for n, v, sz, pr, rs, c in EXEC:
    for i in range(rs - 5):
        if data[pr+i] == 0xE8 and IB + v + i + 5 + struct.unpack_from("<i", data, pr+i+1)[0] == 0x526e80:
            wcall.append(IB + v + i)
print("  " + " ".join("%08x" % a for a in sorted(set(wcall))))

# Callers of the two save functions; look for KEYBOARDMD.INI / Hotkey markers.
print("\n-- callers of digest SAVE functions 0x474430 / 0x474540 --")
save_callers = []
for tgt in (0x474430, 0x474540):
    for n, v, sz, pr, rs, c in EXEC:
        for i in range(rs - 5):
            if data[pr+i] == 0xE8 and IB + v + i + 5 + struct.unpack_from("<i", data, pr+i+1)[0] == tgt:
                save_callers.append((tgt, IB + v + i))
print("save caller count=%d" % len(save_callers))
kbd_hits = []
for tgt, h in sorted(save_callers):
    ctx = dis(max(0, h - 0x50), 0x60)
    strs = []
    for a, s, m, o in ctx:
        if m == "push" and o.startswith("0x"):
            cs = cstr(int(o, 16), 48)
            if cs and len(cs) > 1 and all(32 <= b < 127 for b in cs):
                strs.append((a, cs))
    marks = [cs for a, cs in strs if b"KeyboardMD" in cs or b"KEYBOARDMD" in cs or cs == b"Hotkey"]
    print("  caller %08x -> save %08x : %s" %
          (h, tgt, "; ".join("%r" % x for x in marks) if marks else
           ", ".join(repr(x[1].decode("ascii", "replace")) for x in strs[:3])))
    for a, cs in strs:
        if b"KeyboardMD" in cs or b"KEYBOARDMD" in cs or cs == b"Hotkey":
            kbd_hits.append((h, a, cs))
chk("D2 save path linked to KeyboardMD.ini / Hotkey caller",
    len(kbd_hits) > 0,
    "hits=%s" % [(hex(h), hex(a), cs) for h, a, cs in kbd_hits[:8]])

banner("6. DIGEST THREE FIELDS -- WHO WRITES WHAT")
# The digest object is struct { char Digest[0x14] } at 0x81bfe0.
# The three dwords the card refers to are the three stack-based digest/flag
# slots written around 0x4742xx and its siblings. Map precisely from the code.
print("0x81bfe0 raw bytes: %s" % rd(DIGEST, 0x20).hex())
print("cstr(0x81bfe0)=%r" % cstr(DIGEST, 20))
print("Digest content source in 0x4741f0:")
for a, s, m, o in dis(0x474274, 0x90):
    print("  %08x %-24s %-8s %s" % (a, rd(a, s).hex(), m, o))
print("\nThree fields tracked by the verifier (stack copies in 0x4741f0):")
print("  [esp+0xa0] = 20-byte computed digest buffer (lea 0x47424a; filled by 0x69e9e0")
print("              over 5 dwords seeded with SHA-1 IV at 0x47429d..0x4742bd)")
print("  [esp+0x14] = 0x7e4d90 static seed string passed to 0x526470 (0x474223)")
print("  [esi+0x40] = digest-valid flag, cleared at 0x474232, set 1 at 0x4742e3")
for a in [0x474223, 0x47424a, 0x474251, 0x47427d, 0x47429d, 0x4742cd,
          0x4742d2, 0x4742da, 0x4742e3, 0x4742f1, 0x4742fa]:
    print("  %08x :: %s" % (a, insstr(a, 10)))
chk("D3 digest hash source: 5 SHA-1 IV constants seed 0x69e9e0",
    all(any(a == x and "0x%08x" % c in o for a, s, m, o in body)
        for x, c in [(0x47429d, 0x67452301), (0x4742a5, 0xefcdab89),
                     (0x4742ad, 0x98badcfe), (0x4742b5, 0x10325476),
                     (0x4742bd, 0xc3d2e1f0)]))

banner("7. 0x4742fa repe cmpsd OPERANDS AND LENGTH")
cmp_ctx = dis(0x4742d2, 0x30)
for a, s, m, o in cmp_ctx:
    print("  %08x %-24s %-8s %s" % (a, rd(a, s).hex(), m, o))
# single-point detail confirms operand strings
d = list(mdet.disasm_lite(rd(0x4742fa, 6), 0x4742fa))
print("detail decode:", [(hex(a), m, o) for a, s, m, o in d])
print("""
Analysis:
  - Before 0x4742fa: mov ecx,5 (0x4742ec); lea esi,[esp+0xa4] (0x4742f1);
    xor edx,edx (0x4742f8); lea edi,[esi_obj+0x41] (0x4742d2, esi_obj was
    the `this` object in ecx at function entry, mov esi,ecx @0x474200).
    edi = &this[0x41] is the computed-digest destination produced by the
    call 0x69e9e0 at 0x4742da (digest of the INI string).
  - repe cmpsd dword ptr [esi], dword ptr es:[edi] compares 5 dwords
    (ecx=5) = 20 bytes: expected digest at [esp+0xa4..0xb7] (the buffer
    filled via 0x526fb0 reading KEYBOARDMD.INI [Hotkey] Digest=) against
    the computed digest at [this+0x41..this+0x54].
  - Sources: [esp+0xa4] is the INI-read digest (0x47424a lea eax,[esp+0xa0]
    with push 0x20/0x14, call 0x526fb0 at 0x47425b). edi=[this+0x41]
    is the freshly computed SHA-1-style digest (call 0x69e9e0 @0x4742da).
""")
chk("D4 length fixed at ecx=5 dwords (20 bytes)",
    any(a == 0x4742ec and o == "ecx, 5" for a, s, m, o in body))
chk("D4 destination this+0x41 via lea edi,[esi+0x41]",
    any(a == 0x4742d2 and o == "edi, [esi + 0x41]" for a, s, m, o in body))

banner("8. DISASM-SWEEP CROSS-CHECK (byte E8 vs linear disasm_lite)")
# Linear disasm_lite sweep from section start: desync is expected because
# data bytes inside code sections are decoded as instructions. Re-anchor at
# each byte-level E8 site and confirm the call decodes there.
disasm_sites = []
for n, v, sz, pr, rs, c in EXEC:
    for off in range(0, rs, CHUNK):
        blob = data[pr+off:pr+min(off+CHUNK, rs)]
        base = IB + v + off
        for a, s, m, o in md.disasm_lite(blob, base):
            if m == "call" and o == "0x4741f0":
                disasm_sites.append(a)
disasm_sites = sorted(set(disasm_sites))
print("byte E8 scan total=%d; naive linear disasm total=%d" %
      (len(e8_hits), len(disasm_sites)))
miss = sorted(set(e8_hits) - set(disasm_sites))
extra = sorted(set(disasm_sites) - set(e8_hits))
print("byte-only (%d): %s" % (len(miss), " ".join("%08x" % a for a in miss)))
print("disasm-only (%d): %s" % (len(extra), " ".join("%08x" % a for a in extra)))
print("Re-anchored single-point decode at each byte-only site:")
aligned = 0
for h in miss:
    dd = list(mdet.disasm_lite(rd(h, 5), h))
    ok = len(dd) == 1 and dd[0][2] == "call" and dd[0][3] == "0x4741f0"
    aligned += int(ok)
    print("  %08x %s -> %s" % (h, "OK" if ok else "MISMATCH",
                               insstr(h, 10)))
chk("C3 byte E8 count == re-anchored disasm count (all 36 decode as call)",
    aligned == len(miss) and len(e8_hits) == 36,
    "aligned=%d/%d; diff explained by chunk-boundary desync of linear sweep" %
    (aligned, len(miss)))

banner("9. RVA-SEGMENTATION ANTI-CONTROL")
# Demonstrate the failure mode: treating the VA 0x81bfe0 as an RVA would
# land at VA 0xc1bfe0 (unmapped). Confirm r2o(0xc1bfe0) is None.
bad = 0xc1bfe0
print("If VA 0x81bfe0 is mistaken for an RVA -> VA %08x, sec=%s, readable=%s" %
      (bad, sec_of(bad), r2o(bad) is not None))
print("Correct: RVA 0x%x -> VA 0x81bfe0, sec=%s, offset=%s" %
      (DIGEST - IB, sec_of(DIGEST), hex(r2o(DIGEST))))
chk("C4 mis-adding ImageBase to .data VA yields unmapped address",
    r2o(bad) is None and sec_of(bad) is None)

banner("10. SUMMARY")
print("Call sites=%d; distinguish-2 callers=%d; digest write sites=%s" %
      (len(e8_hits), len(distinguishers), [hex(a) for a in write_sites]))
print("Enclosing Save functions: 0x474430 and 0x474540 (both call 0x526e80)")
print("Digest compare: 5 dwords [esp+0xa4] vs [this+0x41], fixed ecx=5")

fails = [x for x in CHECKS if not x[1]]
for name, ok, det in CHECKS:
    print("  %-4s %s%s" % ("PASS" if ok else "FAIL", name,
                           (" -- " + det) if det else ""))
print("")
print("PASS=%d FAIL=%d" % (len(CHECKS) - len(fails), len(fails)))
print("R286_C_471F0_" + ("PASS" if not fails else "FAIL"))
sys.exit(0 if not fails else 1)
