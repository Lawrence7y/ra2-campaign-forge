#!/usr/bin/env python3
# R291P audit pass 6 (final): re-pin the four evidence files and mechanically
# compare their stated numeric claims with the independently measured values.
# Read-only. Emits PASS/FAIL candidate lines; no writes.
import hashlib, json, os, re, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
F = {
    "A.py": "_r291/r291p/cardA/cardA.py",
    "A.txt": "_r291/r291p/cardA/cardA.txt",
    "B.py": "_r291/r291p/cardB/cardB.py",
    "B.txt": "_r291/r291p/cardB/cardB.txt",
}
blobs = {}
print("=== PIN ===")
print("now=%s" % time.strftime("%Y-%m-%dT%H:%M:%S"))
for k, rel in F.items():
    b = open(os.path.join(ROOT, rel), "rb").read()
    blobs[k] = b
    txt = b.decode("utf-8", "replace")
    print("%s sha256=%s bytes=%d lines=%d bt=%d cr=%d" % (
        k, hashlib.sha256(b).hexdigest(), len(b), b.count(b"\n"),
        b.count(b"\x60"), b.count(b"\x0d")))

A = blobs["A.txt"].decode("utf-8", "replace")
B = blobs["B.txt"].decode("utf-8", "replace")
Ap = blobs["A.py"].decode("utf-8", "replace")
Bp = blobs["B.py"].decode("utf-8", "replace")

def has(text, s):
    return s in text

CHECKS = []
def ck(name, ok, detail):
    CHECKS.append((name, ok, detail))

# --- check 1: PE sha + row count stated by both cards ---
SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ck("C1a cardA states measured PE SHA256",
   has(A, SHA), "measured " + SHA)
ck("C1b cardB states measured PE SHA256",
   has(B, SHA), "measured " + SHA)
ck("C1c cardA states measured insn row count 1392706",
   has(A, "1392706"), "measured four_column_rows=1392706")
ck("C1d cardB states measured insn row count 1392706",
   has(B, "1392706"), "measured four_column_rows=1392706")
ck("C1e cardA states last TSV address 0x7e038c",
   has(A, "0x7e038c"), "measured last=0x7e038c")

# --- check 2: class identity + anchors ---
ck("C2a cardA states 0x7e1af4 -> CCINIClass count 1",
   "CCINI target 0x7e1af4 exact-hit count: 1" in A and "class name: CCINIClass" in A,
   "symbols.json exact vtable_va 007E1AF4 hits=1 name=CCINIClass vfunc_count=1 slot0=0040E4A0 bases=CCINIClass/INIClass")
ck("C2b cardA states 0x7eee54 -> VectorClass count 1",
   "VEC target 0x7eee54 exact-hit count: 1" in A and "?$VectorClass@PAVMultiplayerTeam@@" in A,
   "symbols hits=1 name=?$VectorClass@PAVMultiplayerTeam@@ vfunc_count=7 slot0=005D8810")
ck("C2c cardB states 0x7eee54 slot3 0x5d83e0 and 0x7eed60 slot3 0x5c0e50",
   "slot3\t0x005D83E0" in B and "slot3\t0x005C0E50" in B,
   "PE dword 0x7eee54+0xc=0x005d83e0 ; 0x7eed60+0xc=0x005c0e50")
ck("C2d both cards state the three PE dword anchors",
   has(A, "c707f41a7e00") and has(A, "c706f41a7e00") and has(B, "c70754ee7e00"),
   "0x5d5c23=c707f41a7e00 0x5d6826=c706f41a7e00 0x5d5d89=c70754ee7e00")

# --- check 3: Card A path claims ---
ck("C3a cardA path A function bounds 0x5d5b60..0x5d5d1d 135 insns",
   "function start: 0x5d5b60" in A and "instruction count start..end inclusive: 135" in A,
   "measured rows in 0x5d5b60..0x5d5d1d = 135, last row ret 0x18")
ck("C3b cardA path B function bounds 0x5d67b0..0x5d688d 71 insns",
   "function start: 0x5d67b0" in A and "instruction count start..end inclusive: 71" in A,
   "measured rows in 0x5d67b0..0x5d688d = 71, last row ret")
ck("C3c cardA path A 17 immediate calls incl 0x49e8e0 at 0x5d5c10 and 0x49ea10 at 0x5d5c18",
   "immediate call count inside function: 17" in A and
   "call site 0x5d5c10" in A and "0x49e8e0" in A and
   "call site 0x5d5c18" in A and "0x49ea10" in A,
   "measured 17 calls; 0x5d5c10->0x49e8e0, 0x5d5c18->0x49ea10 (Path A function, NOT path2)")
ck("C3d cardA path B 8 immediate calls incl 0x40e320 at 0x5d67f2 and 0x40e340 at 0x5d6801",
   "immediate call count inside function: 8" in A and "0x40e320" in A and "0x40e340" in A,
   "measured 8 calls; 0x5d67f2->0x40e320, 0x5d6801->0x40e340")
ck("C3e cardA xrefs to 0x5d5b60 = 7 and to 0x5d67b0 = 2",
   "refs to function start 0x5d5b60: 7" in A and "refs to function start 0x5d67b0: 2" in A,
   "measured 7 calls (0x5c0df3..0x5cb3c3) and 2 calls (0x668ba0,0x679dc6)")
ck("C3f cardA states 0x7c8e17 is an instruction row and a call target (2832 calls)",
   "Instruction row at 0x7c8e17: True" in A and "Exact-operand references to 0x7c8e17 in TSV: 2832" in A,
   "measured row 0x7c8e17 push 1; exact-operand call refs=2832; it is a call target, not a memory constant")
ck("C3g cardA states path A push 0x58 at 0x5d5bd9 feeding call 0x7c8e17 at 0x5d5bf9",
   "0x5d5bd9" in A and "push 0x58" in A,
   "measured 005d5bd9 push 0x58 then 005d5bf9 call 0x7c8e17 (same function 0x5d5b60)")
ck("C3h cardA states path B push 0x58 at 0x5d67c7 immediately before call 0x5d67c9",
   "0x5d67c7" in A,
   "measured 005d67c7 push 0x58 ; 005d67c9 call 0x7c8e17 (adjacent)")
ck("C3i cardA does NOT claim an allocation inside a function owned by 0x5d5c23",
   "function start: 0x5d5c23" not in A,
   "measured: 0x5d5c23 has 0 direct call/jmp refs, so it is not a function entry; its containing function 0x5d5b60 does push 0x58")

# --- check 4: Card B claims ---
ck("C4a cardB states exact stores of 0x7eee54 = 4 at the measured sites",
   "exact_operand_store_count\t4" in B and "0x5d5d89" in B and "0x5d7f86" in B
   and "0x5d8816" in B and "0x5d8866" in B,
   "measured exactly 4: 5d5d89,5d7f86,5d8816,5d8866")
ck("C4b cardB states tail bounds 0x5d5d20..0x5d5dad rows 55 and 0x5d5b5b..0x5d5d1d rows 140",
   "start=0x005d5d20\tend_ret=0x005d5dad\trows=55" in B and
   "start=0x005d5b5b\tend_ret=0x005d5d1d\trows=140" in B,
   "measured 55 and 140 (0x5d5b5b row is nop padding; real entry 0x5d5b60)")
ck("C4c cardB states slot3 call 0x5d5d56 uses EAX=vtbl [esi+8], ECX=EDI=[esi+8]",
   "ff500c" in B and "0x5d5d4e" in B and "0x5d5d51" in B and "0x5d5d54" in B,
   "measured 005d5d4e mov eax,[esi+8]; 005d5d51 lea edi,[esi+8]; 005d5d54 mov ecx,edi; 005d5d56 call [eax+0xc]")
ck("C4d cardB states vtable reinstall 0x5d5d89 writes 0x7eee54 through EDI",
   "vtable_reinstall\t005d5d89" in B,
   "measured 005d5d89 mov dword ptr [edi], 0x7eee54 ; PE bytes c70754ee7e00")
ck("C4e cardB states zero direct call/jmp refs to 0x5c0e50 and 0x5d7f20",
   "target\t0x5c0e50\tcall_count\t0" in B and "target\t0x5d7f20\tcall_count\t0" in B,
   "measured 0 and 0 over all direct branch mnemonics")
ck("C4f negative controls 0x7eee55/0x5c0e51/0x5d7f21 are zero under exact operand matching",
   "0x7eee55" in B and "0x5c0e51" in B and "0x5d7f21" in B,
   "measured exact-operand and substring counts all 0 for the three controls")

# --- check 5: hygiene ---
ck("C5a zero literal backtick bytes in all four files",
   all(blobs[k].count(b"\x60") == 0 for k in F),
   "bt counts: " + ",".join("%s=%d" % (k, blobs[k].count(b"\x60")) for k in F))
ck("C5b zero CR bytes in all four files",
   all(blobs[k].count(b"\x0d") == 0 for k in F),
   "cr counts: " + ",".join("%s=%d" % (k, blobs[k].count(b"\x0d")) for k in F))

# --- check 6: runtime claims as fact ---
LAND = [L for L in B.split("\n") if "target" in L and "0x5d83e0" in L and "via 0x7eee54" in L]
UNDET = [L for L in A.split("\n") if "Statically undecidable" in L]
UNDET_B = [L for L in B.split("\n") if "Statically undecidable" in L]
print("=== E. RUNTIME-CLAIM SURFACE ===")
print("B landing-point lines: %d" % len(LAND))
for L in LAND:
    print("  LAND: " + L.strip())
print("A undecidability lines: %d" % len(UNDET))
for L in UNDET:
    print("  A-UNDET: " + L.strip()[:300])
print("B undecidability lines: %d" % len(UNDET_B))
for L in UNDET_B:
    print("  B-UNDET: " + L.strip()[:300])
others = []
for tag, txt in (("A", A), ("B", B)):
    for L in txt.split("\n"):
        low = L.lower()
        if any(k in low for k in ("runtime allocation address", "heap instance", "element instance",
                                  "instantiation", "parameter count", "argument count",
                                  "runtime address", "at runtime")):
            others.append("%s: %s" % (tag, L.strip()[:220]))
print("other runtime-phrase lines: %d" % len(others))
for L in others:
    print("  " + L)
ck("C6a neither card states a runtime allocation address or heap instance as fact",
   not [L for L in others if "undecidable" not in L.lower() and "not " not in L.lower()],
   "all runtime-phrase hits are inside explicit undecidability statements or negatives")
ck("C6b cardB states a dynamic virtual-dispatch landing point as fact",
   len(LAND) == 0,
   "found %d line(s) asserting target 0x5d83e0 via 0x7eee54 at 0x5d5d56; the ctor installs 0x7eee34 at +8 (slot3 0x5d80b0), so 0x5d83e0 is only reachable once the +8 vtable is 0x7eee54" % len(LAND))

print("=== F. RESULT TABLE ===")
for name, ok, detail in CHECKS:
    print("%s | %s | %s" % ("PASS" if ok else "FAIL", name, detail))
print("PASS=%d FAIL=%d" % (sum(1 for _, ok, _ in CHECKS if ok),
                           sum(1 for _, ok, _ in CHECKS if not ok)))
print("=== DONE ===")
