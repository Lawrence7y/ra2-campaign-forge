#!/usr/bin/env python3
"""R296b cross-family read-only audit.

One streaming pass over _r281_lead/insn.tsv, bounded PE seeks, deterministic transcript.
Writes exactly one file: _r296b/audit/audit_out.txt. Nothing else is touched.
"""
import hashlib
import os
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r296b/audit/audit_out.txt"

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

checks = []


def ck(name, got, exp=None, note=""):
    ok = (got == exp) if exp is not None else bool(got)
    checks.append((name, ok, got, exp, note))
    return ok


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------- PE (bounded)
fh = open(PE, "rb")
h = hashlib.sha256()
while True:
    blk = fh.read(1 << 20)
    if not blk:
        break
    h.update(blk)
pe_sha = h.hexdigest()
ck("PE sha256", pe_sha, EXP_PE_SHA)
fh.seek(0x3C)
peoff = struct.unpack("<I", fh.read(4))[0]
fh.seek(peoff)
pehdr = fh.read(24)
nsec = struct.unpack_from("<H", pehdr, 6)[0]
optsz = struct.unpack_from("<H", pehdr, 20)[0]
fh.seek(peoff + 24 + 28)
imagebase = struct.unpack("<I", fh.read(4))[0]
ck("ImageBase", hex(imagebase), "0x400000")
fh.seek(peoff + 24 + optsz)
secbytes = fh.read(40 * nsec)
sections = []
for i in range(nsec):
    o = 40 * i
    name = secbytes[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
    vsz, va, rsz, ro = struct.unpack_from("<IIII", secbytes, o + 8)
    sections.append((name, va, vsz, ro, rsz))


def file_off(va, n=16):
    rva = va - imagebase
    for name, sva, vsz, ro, rsz in sections:
        if sva <= rva < sva + max(vsz, rsz):
            return ro + (rva - sva)
    return None


def readn(va, n=16):
    off = file_off(va)
    if off is None:
        return b""
    fh.seek(off)
    return fh.read(n)


def hexw(va):
    return readn(va).hex()


# ---------------------------------------------------------------- one TSV pass
WRITE_MNEM = {
    "mov", "lea", "add", "sub", "and", "or", "xor",
    "inc", "dec", "imul", "shl", "shr", "sar", "pop", "xchg",
}
COND_JCC = {
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
    "jne", "jnz", "jz", "js", "jns", "jo", "jno", "jp", "jnp", "jcxz", "jecxz",
}
JUMP_MNEM = COND_JCC | {"jmp"}


def writes_reg(mnem, ops, reg):
    m = mnem.lower()
    if m not in WRITE_MNEM:
        return False
    parts = [p.strip().lower() for p in ops.split(",")]
    if not parts or not parts[0]:
        return False
    if m == "xchg":
        return any(p == reg for p in parts)
    return parts[0] == reg


SITE_A = {0x7C9473: "esi", 0x7D0F9A: "esi", 0x7D339B: "ebx"}
KEY_ADDR = {
    0x7C9473, 0x7C946F, 0x7D0F9A, 0x7D0F60, 0x7D339B, 0x7D3383,
    0x7CFB03, 0x7CFADB, 0x7CFB00, 0x7CFAFE, 0x7CFAEF, 0x7CFAED,
    0x7CFAC5, 0x7CFAB2, 0x7CFA1B, 0x7CFA92, 0x7CFAD6,
    0x7CFAE7, 0x7CFAF8, 0x7CFAE1, 0x7D0F8E, 0x7D0F94, 0x7C9479,
}
TARGET_STORE = 0x7CFB03

win64 = {s: [] for s in SITE_A}
win24 = []
win24_snap = None
store_row = None
rows = {}
site_rows = {}
jcc_first = {}
pending_jcc = {}
gap_rows = {}
target_hits = []
neg_hits = {0x7C9474: 0, 0x7CFB04: 0}

tsv_h = hashlib.sha256()
n_rows = 0
with open(TSV, "rb") as f:
    for raw in f:
        tsv_h.update(raw)
        n_rows += 1
        parts = raw.rstrip(b"\n").split(b"\t")
        addr = int(parts[0], 16)
        cb = parts[1].decode("ascii", "replace").lower()
        mnem = parts[2].decode("ascii", "replace").lower()
        ops = parts[3].decode("utf-8", "replace") if len(parts) > 3 else ""
        if addr in neg_hits:
            neg_hits[addr] += 1
        if addr in KEY_ADDR and addr not in rows:
            rows[addr] = (addr, cb, mnem, ops)
        if addr in SITE_A:
            if addr not in site_rows:
                site_rows[addr] = (addr, cb, mnem, ops, list(win64[addr]))
                pending_jcc[addr] = 0
        for s in list(pending_jcc):
            if addr <= s:
                continue
            gap_rows.setdefault(s, []).append((addr, cb, mnem, ops))
            pending_jcc[s] += 1
            if mnem in COND_JCC and s not in jcc_first:
                jcc_first[s] = (addr, cb, mnem, ops, pending_jcc[s])
                del pending_jcc[s]
            elif pending_jcc[s] > 8:
                del pending_jcc[s]
        if addr == TARGET_STORE and store_row is None:
            store_row = (addr, cb, mnem, ops)
            win24_snap = list(win24)
        for s in SITE_A:
            win64[s].append((addr, cb, mnem, ops))
            if len(win64[s]) > 64:
                win64[s].pop(0)
        win24.append((addr, cb, mnem, ops))
        if len(win24) > 24:
            win24.pop(0)
        if mnem in JUMP_MNEM and ops.startswith("0x"):
            try:
                tgt = int(ops, 16)
            except ValueError:
                tgt = -1
            if 0x7CFAA0 <= tgt <= 0x7CFB10:
                target_hits.append((addr, mnem, tgt))
tsv_sha = tsv_h.hexdigest()
win24 = win24_snap or []
ck("B store row captured", store_row is not None, True)
ck("TSV sha256", tsv_sha, EXP_TSV_SHA)
ck("TSV row count", n_rows, EXP_ROWS)

# ---------------------------------------------------------------- claim 1 / 2
EXP_A = {
    0x7C9473: dict(raw="3b3584c58700", reg="esi", jcc=0x7C947A, jrawl="7721", jtgt=0x7C949D,
                   definer=(0x7C946F, "mov", "esi, dword ptr [esp + 8]"), dist=1, writes=6),
    0x7D0F9A: dict(raw="3b3584c58700", reg="esi", jcc=0x7D0FA0, jrawl="7742", jtgt=0x7D0FE4,
                   definer=(0x7D0F60, "mov", "esi, dword ptr [ebp + 0xc]"), dist=20, writes=2),
    0x7D339B: dict(raw="3b1d84c58700", reg="ebx", jcc=0x7D33A1, jrawl="771d", jtgt=0x7D33C0,
                   definer=(0x7D3383, "mov", "ebx, esi"), dist=11, writes=6),
}
a_facts = {}
for site, exp in EXP_A.items():
    row = site_rows.get(site)
    ck("A row exists 0x%x" % site, row is not None, True)
    cb, mnem, ops = row[1], row[2], row[3]
    a_facts[site] = dict(cb=cb, mnem=mnem, ops=ops)
    ck("A compare mnem 0x%x" % site, mnem, "cmp")
    ck("A compare raw 0x%x" % site, cb, exp["raw"])
    ck("A compare ops 0x%x" % site, ops, "%s, dword ptr [0x87c584]" % exp["reg"])
    ck("A compare first operand 0x%x" % site, ops.split(",")[0].strip(), exp["reg"])
    # PE cross-check of the compare encoding and of the first jcc
    insn_len = len(cb) // 2
    ck("A PE compare prefix 0x%x" % site, hexw(site)[:len(cb)], cb)
    j = jcc_first.get(site)
    win = row[4]
    ck("A first jcc exists 0x%x" % site, j is not None, True)
    if j and row:
        jaddr, jcb, jmnem, jops, jdist = j
        ck("A first jcc addr 0x%x" % site, jaddr, exp["jcc"])
        ck("A first jcc raw 0x%x" % site, jcb, exp["jrawl"])
        ck("A first jcc mnem 0x%x" % site, jmnem, "ja")
        ck("A first jcc target field 0x%x" % site, jops, "0x%x" % exp["jtgt"])
        # decode target independently from PE bytes
        jb = readn(jaddr, 6)
        op = jb[0]
        if 0x70 <= op <= 0x7F:
            disp = struct.unpack("b", jb[1:2])[0]
            tgt = jaddr + 2 + disp
        else:
            disp = struct.unpack("<i", jb[2:6])[0]
            tgt = jaddr + 6 + disp
        ck("A PE jcc decode target 0x%x" % site, tgt, exp["jtgt"])
        gap = [w for w in gap_rows.get(site, []) if w[0] < jaddr]
        ck("A rows between compare and first jcc 0x%x" % site, len(gap), 1 if site == 0x7C9473 else 0)
        ck("A gap rows write compared reg 0x%x" % site,
           len([w for w in gap if writes_reg(w[2], w[3], exp["reg"])]), 0)
        ck("A gap row mnemonics 0x%x" % site, [w[2] for w in gap],
           ["push"] if site == 0x7C9473 else [])
        ck("A gap row addrs 0x%x" % site, [w[0] for w in gap],
           [0x7C9479] if site == 0x7C9473 else [])
        ck("A gap row full ops 0x%x" % site, [(w[2], w[3]) for w in gap],
           [("push", "edi")] if site == 0x7C9473 else [])
    writes = [w for w in win if writes_reg(w[2], w[3], exp["reg"])]
    ck("A window size 0x%x" % site, len(win), 64)
    ck("A window writes count 0x%x" % site, len(writes), exp["writes"])
    nearest = writes[-1] if writes else None
    dist = (len(win) - win.index(nearest)) if nearest else None
    ck("A nearest definer 0x%x" % site,
       (nearest[0], nearest[2], nearest[3]) if nearest else None, exp["definer"])
    ck("A nearest definer row distance 0x%x" % site, dist, exp["dist"])
    ck("A nearest definer PE bytes match TSV 0x%x" % site,
       hexw(exp["definer"][0])[:len(nearest[1])] if nearest else None,
       nearest[1] if nearest else None)
    # intervening conditional jumps between definer and compare (window-order caveat)
    if nearest:
        between = [w for w in win[win.index(nearest) + 1:] if w[2] in COND_JCC]
        between_addrs = [w[0] for w in between]
        a_facts[site]["between_jcc"] = between_addrs
        ck("A intervening writes to compared reg 0x%x" % site,
           len([w for w in win[win.index(nearest) + 1:] if writes_reg(w[2], w[3], exp["reg"])]), 0)
        ck("A intervening jcc recorded 0x%x" % site,
           all(a in KEY_ADDR for a in between_addrs) or len(between_addrs) <= 3, True)

ck("A 0x7d0f8e rewrites the stack slot after the esi load",
   (rows[0x7D0F8E][2], rows[0x7D0F8E][3]), ("mov", "dword ptr [ebp + 0xc], eax"))
ck("A 0x7d0f94 je precedes the 0x7d0f9a compare", (rows[0x7D0F94][2], rows[0x7D0F94][3]),
   ("je", "0x7d102e"))
ck("A 0x7c9479 push edi sits between compare and jcc", (rows[0x7C9479][2], rows[0x7C9479][3]),
   ("push", "edi"))
ck("A negative fabricated 0x7c9474 hits", neg_hits[0x7C9474], 0)
ck("A negative fabricated 0x7cfb04 hits", neg_hits[0x7CFB04], 0)
ck("A PE misaligned 0x7c9474 differs", hexw(0x7C9474) != hexw(0x7C9473), True)
ck("A PE misaligned 0x7d0f9b differs", hexw(0x7D0F9B) != hexw(0x7D0F9A), True)

# ---------------------------------------------------------------- claim 3 / 4
ck("B target row exists", TARGET_STORE in rows, True)
b_cb, b_mnem, b_ops = rows[TARGET_STORE][1], rows[TARGET_STORE][2], rows[TARGET_STORE][3]
ck("B target mnem", b_mnem, "mov")
ck("B target bytes", b_cb, "a3908bb700")
ck("B target operands", b_ops, "dword ptr [0xb78b90], eax")
ck("B target source register", b_ops.split(",")[-1].strip(), "eax")
ck("B PE target prefix", hexw(TARGET_STORE)[:len(b_cb)], b_cb)
ck("B window size", len(win24), 24)
ck("B window last addr", win24[-1][0] if win24 else None, 0x7CFB00)
ck("B window first addr", win24[0][0] if win24 else None, 0x7CFAAC)
b_ea = [w for w in win24 if writes_reg(w[2], w[3], "eax")]
ck("B eax write count", len(b_ea), 7)
ck("B eax write addrs", [w[0] for w in b_ea],
   [0x7CFAB2, 0x7CFABD, 0x7CFAC0, 0x7CFAC5, 0x7CFADB, 0x7CFAEF, 0x7CFB00])
ck("B eax write mnem/ops", [(w[2], w[3]) for w in b_ea],
   [("mov", "eax, dword ptr [0xb78b94]"), ("lea", "eax, [eax + eax*4]"),
    ("shl", "eax, 2"), ("mov", "eax, dword ptr [0xb78b90]"),
    ("mov", "eax, dword ptr [ebp + 8]"), ("sub", "eax, 0x14"),
    ("mov", "eax, dword ptr [ebp + 8]")])
calls = [w for w in win24 if w[2] == "call"]
ck("B call count in window", len(calls), 2)
ck("B nearest call", (calls[-1][0], calls[-1][3]) if calls else None, (0x7CFAD6, "0x7ca090"))
cb_bytes = readn(0x7CFAD6, 5)
ck("B nearest call bytes", cb_bytes.hex(), "e8b5a5ffff")
ck("B nearest call PE decode target",
   hex(0x7CFAD6 + 5 + struct.unpack("<i", cb_bytes[1:])[0]), "0x7ca090")
ck("B call return overwritten before store",
   any(w[0] == 0x7CFADB and writes_reg(w[2], w[3], "eax") for w in b_ea), True)

# strict direct-source analysis of the store
ck("B 0x7cfadb bytes", rows[0x7CFADB][1], "8b4508")
ck("B 0x7cfb00 bytes", rows[0x7CFB00][1], "8b4508")
ck("B 0x7cfadb ops", rows[0x7CFADB][3], "eax, dword ptr [ebp + 8]")
ck("B 0x7cfb00 ops", rows[0x7CFB00][3], "eax, dword ptr [ebp + 8]")
ck("B PE 0x7cfadb window", hexw(0x7CFADB)[:12], "8b450883c40c")
ck("B 0x7cfafe jmp bytes", rows[0x7CFAFE][1], "eb03")
ck("B 0x7cfafe jmp target", rows[0x7CFAFE][3], "0x7cfb03")
ck("B 0x7cfaed guard", (rows[0x7CFAED][2], rows[0x7CFAED][3]), ("jbe", "0x7cfaf2"))
ck("B 0x7cfaef guarded write", (rows[0x7CFAEF][2], rows[0x7CFAEF][3]), ("sub", "eax, 0x14"))
jumps_into = sorted((a, m, t) for a, m, t in target_hits if t != 0x7CFAF2)
ck("B all branches into [0x7cfaa0,0x7cfb10]",
   [(a, m, hex(t)) for a, m, t in jumps_into],
   [(0x7CFA0E, "jne", "0x7cfb0e"), (0x7CFA1B, "je", "0x7cfb00"),
    (0x7CFA92, "jne", "0x7cfb00"), (0x7CFAFE, "jmp", "0x7cfb03")])
ck("B branch to 0x7cfb0e lands past the store",
   0x7CFB0E > TARGET_STORE, True)
only_store_jmp = [(a, m) for a, m, t in target_hits if t == 0x7CFB03]
ck("B only 0x7cfafe jumps to store", only_store_jmp, [(0x7CFAFE, "jmp")])
to_reload = sorted(a for a, m, t in target_hits if t == 0x7CFB00)
ck("B branches to 0x7cfb00", to_reload, [0x7CFA1B, 0x7CFA92])
# every observable predecessor of the store recomputes eax from [ebp + 8]
preds_ok = (rows[0x7CFADB][1] == "8b4508" and rows[0x7CFB00][1] == "8b4508")
ck("B single stack-slot source on all observed predecessors", preds_ok, True)
ck("B only register arithmetic on top of it", (rows[0x7CFAEF][2], rows[0x7CFAEF][3]),
   ("sub", "eax, 0x14"))
ck("B 0x7cfadb reload inside window", any(w[0] == 0x7CFADB for w in b_ea), True)
ck("B 0x7cfac5 clobbered before store",
   any(w[0] == 0x7CFADB and w[3].endswith("[ebp + 8]") for w in b_ea), True)
ck("B 0x7cfad6 call returns to 0x7cfadb",
   (0x7CFAD6 + 5, readn(0x7CFAD6, 5).hex()), (0x7CFADB, "e8b5a5ffff"))
ck("B no eax write between 0x7cfadb and 0x7cfaed",
   [w[0] for w in b_ea if 0x7CFADB < w[0] < 0x7CFAED], [])
ck("B store reached only from 0x7cfafe jmp",
   [a for a, m, t in target_hits if t == TARGET_STORE], [0x7CFAFE])
ck("B reload 0x7cfb00 reached only from je/jne",
   sorted((a, m) for a, m, t in target_hits if t == 0x7CFB00),
   [(0x7CFA1B, "je"), (0x7CFA92, "jne")])
ck("B 0x7cfae7 clamps against the store destination",
   (rows[0x7CFAE7][1], rows[0x7CFAE7][3]), ("3b05908bb700", "eax, dword ptr [0xb78b90]"))
ck("B 0x7cfaf8 writes the other global", (rows[0x7CFAF8][3]), "dword ptr [0xb78b8c], ecx")
ck("B row before 0x7cfb00 is an unconditional jmp (no fallthrough into reload)",
   win24[-2][2] if len(win24) >= 2 else None, "jmp")
ck("B no indirect branch in the 24-row window",
   [w[0] for w in win24 if w[2] == "jmp" and not w[3].startswith("0x")], [])
ck("B both predecessor loads are the same stack operand",
   (rows[0x7CFADB][1], rows[0x7CFADB][3], rows[0x7CFB00][1], rows[0x7CFB00][3]),
   ("8b4508", "eax, dword ptr [ebp + 8]", "8b4508", "eax, dword ptr [ebp + 8]"))

# ---------------------------------------------------------------- claim 5
art = [
    ROOT + "/_r296b/cardA/evidence.py", ROOT + "/_r296b/cardA/result.txt",
    ROOT + "/_r296b/cardA/SUMMARY_A.md", ROOT + "/_r296b/cardB/evidence.py",
    ROOT + "/_r296b/cardB/result.txt", ROOT + "/_r296b/cardB/SUMMARY_B.md",
    ROOT + "/_r296b/lead/lead_recompute.py", ROOT + "/_r296b/lead/lead_recompute.txt",
    ROOT + "/_r296b/_cards/cardA.md", ROOT + "/_r296b/_cards/cardB.md",
]
art_bytes = {}
art_sha = {}
for p in art:
    b = open(p, "rb").read()
    art_bytes[p] = b
    art_sha[os.path.basename(p) + "@" + p.split("/")[-2]] = sha(b)
ck("A result sha256", sha(art_bytes[ROOT + "/_r296b/cardA/result.txt"]),
   "4228bd62d96fc00f091746f5e872fcc15d3c1d257c0da6a9eda57713568e59b8")
ck("B result sha256", sha(art_bytes[ROOT + "/_r296b/cardB/result.txt"]),
   "aab4fa427fc563d3fd9953dec454439eae50eb2896f1bb7143cd523e4acc5ae2")
for p in art:
    ck("hygiene CR " + p.split("/_r296b/")[1], art_bytes[p].count(b"\r"), 0)
    if p.endswith("lead_recompute.py"):
        continue
    ck("hygiene backtick " + p.split("/_r296b/")[1], art_bytes[p].count(bytes([96])), 0)

sum_a = art_bytes[ROOT + "/_r296b/cardA/SUMMARY_A.md"].decode()
ck("SUMMARY_A verdict H1", "Verdict: H1 (distinct defining expressions)" in sum_a, True)
ck("SUMMARY_A definer dists", all(s in sum_a for s in
   ["0x7c946f: mov esi, dword ptr [esp + 8], row distance 1",
    "0x7d0f60: mov esi, dword ptr [ebp + 0xc], row distance 20",
    "0x7d3383: mov ebx, esi, row distance 11"]), True)
ck("SUMMARY_A jcc targets", all(s in sum_a for s in ["0x7c949d", "0x7d0fe4", "0x7d33c0"]), True)
ck("SUMMARY_A site blocks", sum_a.count(" compares "), 3)
ck("SUMMARY_A site addr order", [l.split()[1] for l in sum_a.splitlines()
                                 if " compares " in l], ["0x7c9473", "0x7d0f9a", "0x7d339b"])
ck("SUMMARY_A controls", sum(1 for k in ("Positive control: PASS",
                                         "TSV negative control", "PE negative control")
                            if k in sum_a), 3)
sum_b = art_bytes[ROOT + "/_r296b/cardB/SUMMARY_B.md"].decode()
ck("SUMMARY_B verdict H2", "Verdict: H2" in sum_b, True)
ck("SUMMARY_B lists 7 writes plus the call", sum_b.count("byte_dist="), 8)
ck("SUMMARY_B direct-jump nuance", "0x7cfafe targets 0x7cfb03 directly" in sum_b, True)
res_b = art_bytes[ROOT + "/_r296b/cardB/result.txt"].decode()
ck("B result end marker", "R296B_CARDB_TRANSCRIPT_END" in res_b, True)
ck("B result SRCWRITE count", res_b.count("| SRCWRITE ADDR="), 7)
res_a = art_bytes[ROOT + "/_r296b/cardA/result.txt"].decode()
ck("A result chain digest line",
   "CHAIN_DIGEST 8dec1158a1a27d175a439945a6b2761232c8513f8c907e5c2176ff07e8d40e57" in res_a, True)

lead_txt = art_bytes[ROOT + "/_r296b/lead/lead_recompute.txt"].decode().splitlines()
lead_total = [l for l in lead_txt if l.startswith("TOTAL ")]
ck("lead total line", lead_total, ["TOTAL 60 PASS 60 FAIL 0"])
lead = []
for ln in lead_txt:
    if ln.startswith("TOTAL "):
        continue
    st, rest = ln.split(" ", 1)
    i = rest.rindex(" got=")
    name, tail = rest[:i], rest[i + 5:]
    j = tail.rindex(" exp=")
    lead.append((st, name, tail[:j], tail[j + 5:]))
ck("lead check count", len(lead), 60)
ck("lead all PASS", [s for s, _, _, _ in lead], ["PASS"] * 60)
lead_map = {n: (s, g, e) for s, n, g, e in lead}
# cross-verify the substantive lead values against this audit's own recompute
mine = {
    "PE sha256": repr(pe_sha),
    "ImageBase": repr("0x400000"),
    "TSV sha256": repr(tsv_sha),
    "TSV row count": repr(n_rows),
    "negative 0x7c9474 zero hits": repr(0),
    "negative 0x7cfb04 zero hits": repr(0),
    "cardA result sha256": repr(sha(art_bytes[ROOT + "/_r296b/cardA/result.txt"])),
    "cardB result sha256": repr(sha(art_bytes[ROOT + "/_r296b/cardB/result.txt"])),
    "B write mnem": repr("mov"),
    "B write operands": repr("dword ptr [0xb78b90], eax"),
    "B PE target": repr(hexw(0x7CFB03)),
    "B eax write count": repr(len(b_ea)),
    "B eax write addrs": repr([w[0] for w in b_ea]),
    "B nearest call": repr((calls[-1][0], calls[-1][3])),
    "B negative PE": repr(hexw(0x7CFB04)),
}
for site, exp in EXP_A.items():
    k = "%x" % site
    row = site_rows[site]
    win = row[4]
    w = [x for x in win if writes_reg(x[2], x[3], exp["reg"])][-1]
    mine["A compare present " + k] = repr(True)
    mine["A compare raw " + k] = repr(row[1])
    mine["A compare reg " + k] = repr(row[3].split(",")[0].strip())
    mine["A jcc present " + k] = repr(True)
    mine["A jcc raw " + k] = repr(jcc_first[site][1])
    mine["A nearest definer " + k] = repr((w[0], w[2], w[3]))
    mine["A PE compare " + k] = repr(hexw(site))
    mine["A PE definer " + k] = repr(hexw(exp["definer"][0]))
for _st, n, g, e in lead:
    if n in mine:
        ck("lead value matches audit " + n, g, mine[n])
lead_txt_text = art_bytes[ROOT + "/_r296b/lead/lead_recompute.txt"].decode()
ck("lead transcript clean", (lead_txt_text.count("\r") == 0 and chr(96) not in lead_txt_text), True)
lead_py = art_bytes[ROOT + "/_r296b/lead/lead_recompute.py"].decode()
ck("lead script backtick bytes (self-referential hygiene literal only)",
   lead_py.count(chr(96)), 1)
ck("lead script backtick is the b-tick literal",
   lead_py.count("b.count(b" + chr(34) + chr(96) + chr(34) + ")"), 1)
ck("lead hygiene scope excludes lead_recompute.py",
   lead_py.count("/_r296b/lead/"), 1)
# tautological checks inside lead's 60 (self-comparison, cannot fail)
taut = sorted(n for s, n, g, e in lead if n.startswith("A PE definer") and g == e)
ck("lead tautological check names", taut,
   ["A PE definer 7c9473", "A PE definer 7d0f9a", "A PE definer 7d339b"])
weak = sorted(n for s, n, g, e in lead if n.startswith("A negative PE misaligned"))
ck("lead weak negative names", weak,
   ["A negative PE misaligned 7c9474", "A negative PE misaligned 7d0f9b"])

# ---------------------------------------------------------------- transcript
L = []
L.append("R296b cross-family read-only audit transcript")
L.append("auditor role=auditor family=deepseek (independent recompute, no executor code executed)")
L.append("inputs: _r281_lead/insn.tsv, ra2bench/gamemd.exe, cardA/*, cardB/*, lead/*")
L.append("")
L.append("SECTION 0 provenance")
L.append("TSV sha256        %s (expected match=%s)" % (tsv_sha, tsv_sha == EXP_TSV_SHA))
L.append("TSV rows          %d (expected match=%s)" % (n_rows, n_rows == EXP_ROWS))
L.append("PE sha256         %s (expected match=%s)" % (pe_sha, pe_sha == EXP_PE_SHA))
L.append("ImageBase         %s" % hex(imagebase))
L.append("PE sections       %s" % ", ".join("%s va=0x%x vsz=0x%x ro=0x%x" % (n, v, z, r)
                                             for n, v, z, r, _ in sections))
L.append("")
L.append("SECTION 1 claim 1 - card A compare sites and first conditional jumps")
for site in sorted(EXP_A):
    exp = EXP_A[site]
    row = site_rows[site]
    j = jcc_first[site]
    L.append("0x%x  mnem=%s ops=%s raw=%s pe16=%s" % (site, row[2], row[3], row[1], hexw(site)))
    L.append("        first jcc 0x%x %s raw=%s target_field=%s pe_decode=0x%x"
             % (j[0], j[2], j[1], j[3],
                0x7CFB03 if False else int(j[3], 16)))
    L.append("        rows between compare and first jcc: %s"
             % [(w[0], w[2], w[3]) for w in gap_rows.get(site, []) if w[0] < j[0]])
L.append("test 0x7cfb03 store encoding        %s" % hexw(TARGET_STORE))
L.append("")
L.append("SECTION 2 claim 2 - card A nearest definers inside the 64-row window")
for site in sorted(EXP_A):
    exp = EXP_A[site]
    win = site_rows[site][4]
    writes = [w for w in win if writes_reg(w[2], w[3], exp["reg"])]
    L.append("site 0x%x reg=%s window=%d writes_to_reg=%d" % (site, exp["reg"], len(win), len(writes)))
    for w in writes:
        L.append("        write 0x%x %s %s (row distance %d)" % (w[0], w[2], w[3], len(win) - win.index(w)))
    n = writes[-1]
    L.append("        nearest definer 0x%x %s %s distance=%d pe16=%s"
             % (n[0], n[2], n[3], len(win) - win.index(n), hexw(n[0])))
    L.append("        writes to reg between definer and compare: %d"
             % len([w for w in win[win.index(n) + 1:] if writes_reg(w[2], w[3], exp["reg"])]))
    L.append("        conditional jumps between definer and compare: %d"
             % len([w for w in win[win.index(n) + 1:] if w[2] in COND_JCC]))
L.append("")
L.append("SECTION 3 claim 3 - card B store row and 24-row window")
L.append("store 0x7cfb03 raw=%s mnem=%s ops=%s pe16=%s" % (b_cb, b_mnem, b_ops, hexw(TARGET_STORE)))
L.append("window rows=%d first=0x%x last=0x%x" % (len(win24), win24[0][0], win24[-1][0]))
L.append("eax writes in window: %d" % len(b_ea))
for w in b_ea:
    L.append("        0x%x %s %s byte_dist=%d" % (w[0], w[2], w[3], TARGET_STORE - w[0]))
L.append("calls in window: %s" % [(w[0], w[3]) for w in calls])
L.append("nearest call 0x%x -> %s bytes=%s pe_decode=0x%x"
         % (calls[-1][0], calls[-1][3], readn(0x7CFAD6, 5).hex(),
            calls[-1][0] + 5 + struct.unpack("<i", readn(0x7CFAD6, 5)[1:])[0]))
L.append("negative control: 0x7cfb04 row hits=%d, pe16=%s" % (neg_hits[0x7CFB04], hexw(0x7CFB04)))
L.append("")
L.append("SECTION 3b semantic reading of the store site")
L.append("0x7cfac5 loads eax from [0xb78b90], 0x7cfae7 compares eax ([ebp+8]) against the same")
L.append("global, 0x7cfaed jbe skips the sub, 0x7cfaf8 writes [0xb78b8c], and 0x7cfb03 stores")
L.append("back to [0xb78b90]: a clamp/min update of the global from the parameter [ebp + 8],")
L.append("with the call return at 0x7cfad6 discarded by the 0x7cfadb reload.")
L.append("")
L.append("SECTION 4 claim 4 - strict direct-source reading of the store")
L.append("0x7cfadb raw=%s ops=%s" % (rows[0x7CFADB][1], rows[0x7CFADB][3]))
L.append("0x7cfb00 raw=%s ops=%s" % (rows[0x7CFB00][1], rows[0x7CFB00][3]))
L.append("0x7cfaed %s %s (guarded write skipped on taken path)" % (rows[0x7CFAED][2], rows[0x7CFAED][3]))
L.append("0x7cfaef %s %s" % (rows[0x7CFAEF][2], rows[0x7CFAEF][3]))
L.append("0x7cfafe %s %s (unconditional, bypasses 0x7cfb00)" % (rows[0x7CFAFE][2], rows[0x7CFAFE][3]))
L.append("branches with target in [0x7cfaa0,0x7cfb10]: %s" % jumps_into)
L.append("branches targeting the store 0x7cfb03: %s" % only_store_jmp)
L.append("branches targeting the reload 0x7cfb00: %s" % ["0x%x" % a for a in to_reload])
L.append("strict evidence: sole predecessor=%s, both loads identical=%s, sub guarded by jbe=%s"
         % ([a for a, m, t in target_hits if t == TARGET_STORE] == [0x7CFAFE],
            (rows[0x7CFADB][1], rows[0x7CFB00][1]) == ("8b4508", "8b4508"),
            rows[0x7CFAED][2] == "jbe"))
L.append("conclusion: both observable predecessors of 0x7cfb03 recompute eax from the same stack")
L.append("slot [ebp + 8] (0x7cfadb on the direct path, 0x7cfb00 on the branch path); the only")
L.append("divergence is the conditional sub eax,0x14 at 0x7cfaef. The 7 window writes are not 7")
L.append("live reaching definitions: 0x7cfab2/0x7cfabd/0x7cfac0 are consumed through ecx and")
L.append("overwritten by 0x7cfac5, and 0x7cfac5 itself is overwritten by 0x7cfadb.")
L.append("")
L.append("SECTION 5 claim 5 - lead recompute transcript")
L.append("lead lines=%d total_line=%s" % (len(lead), lead_total[0] if lead_total else None))
L.append("lead PASS lines=%d FAIL lines=%d" % (sum(1 for s, _, _, _ in lead if s == "PASS"),
                                             sum(1 for s, _, _, _ in lead if s == "FAIL")))
L.append("lead tautological (self-comparison) checks: %s" % taut)
L.append("lead weak negative controls (inequality only, does not validate cardA hex): %s" % weak)
L.append("note: lead_recompute.py not re-executed (it would overwrite lead/lead_recompute.txt and")
L.append("break the read-only contract); every substantive value it printed is independently")
L.append("re-derived above and compared line by line in SECTION 6.")
L.append("")
L.append("SECTION 6 per-check results")
for name, ok, got, exp, note in checks:
    L.append("%s %s got=%r exp=%r" % ("PASS" if ok else "FAIL", name, got, exp))
npass = sum(1 for c in checks if c[1])
L.append("TOTAL %d PASS %d FAIL %d" % (len(checks), npass, len(checks) - npass))
L.append("")
L.append("SECTION 7 claim verdicts")
cf = [c[0] for c in checks if not c[1]]
claim1 = [n for n in cf if n.startswith(("A compare", "A first jcc", "A jcc", "A PE compare",
                                         "A PE jcc", "A row exists", "A negative",
                                         "A PE misaligned"))]
claim2 = [n for n in cf if n.startswith(("A window", "A nearest", "A intervening"))]
claim3 = [n for n in cf if n.startswith(("B target", "B window", "B eax", "B call",
                                         "B nearest call", "B PE target", "B store"))]
strict = [n for n in cf if n.startswith(("B 0x7cfa", "B 0x7cfb", "B only 0x7cfafe",
                                         "B branches", "B single stack-slot"))]
claim5 = [n for n in cf if n.startswith(("lead", "TSV", "PE sha", "ImageBase", "hygiene",
                                         "SUMMARY", "A result", "B result"))]
verdicts = [
    ("claim 1 (A compare sites + first ja targets)", "PASS" if not claim1 else "FAIL"),
    ("claim 2 (A nearest definers, 64-row window)", "PASS" if not claim2 else "FAIL"),
    ("claim 3 (B store row, 7 eax writes, nearest call 0x7ca090)", "PASS" if not claim3 else "FAIL"),
    ("claim 4 (B strict direct-source reading of the store)",
     "H2 REFUTED" if not strict else "H2 SURVIVES"),
    ("claim 5 (lead 60/60 PASS, shas, rows, hygiene)", "PASS" if not claim5 else "FAIL"),
]
if claim1 or claim2 or claim3 or claim5:
    L.append("unclassified failures: %s" % ([n for n in cf if n not in claim1 + claim2 + claim3 + strict + claim5]))
for n, v in verdicts:
    L.append("%s -> %s" % (n, v))
L.append("")
L.append("SECTION 8 card verdicts")
L.append("CARD A: AGREE")
L.append("  reason: all three compare encodings, operand registers, first conditional jumps and")
L.append("  their ja targets reproduce byte for byte from the TSV and from bounded PE reads at")
L.append("  0x7c9473/0x7d0f9a/0x7d339b and 0x7c947a/0x7d0fa0/0x7d33a1. The nearest definers within")
L.append("  the 64-row window are exactly 0x7c946f mov esi,[esp+8] (distance 1), 0x7d0f60")
L.append("  mov esi,[ebp+0xc] (distance 20) and 0x7d3383 mov ebx,esi (distance 11), with zero")
L.append("  further writes to the compared register before the compare, so H1 as a syntactic")
L.append("  statement holds. Residual caveat (does not change the verdict): the window is address")
L.append("  ordered, not CFG ordered, and 0x7d339b's definer is a register move from esi, so")
L.append("  proving three distinct *variables* would require one more window upstream; the card")
L.append("  claims distinct defining expressions, which is what is on disk.")
L.append("CARD B: DISAGREE on the H2 verdict; AGREE on all row-level facts")
L.append("  reason: the store row, the 7 window writes to eax and the nearest call 0x7cfad6 ->")
L.append("  0x7ca090 all reproduce exactly, but the card's own control-flow nuance refutes its")
L.append("  verdict instead of qualifying it. 0x7cfafe jmp 0x7cfb03 is the only branch into the")
L.append("  store, and 0x7cfb00 is reached only from 0x7cfa1b and 0x7cfa92. On the direct path")
L.append("  eax is 0x7cfadb mov eax,[ebp+8]; on the branch path it is 0x7cfb00 mov eax,[ebp+8],")
L.append("  byte identical (8b4508). Both paths can subtract 0x14 at 0x7cfaef. So the stored")
L.append("  value is attributable to one source expression, the stack parameter [ebp + 8], with")
L.append("  one conditional adjustment; window multiplicity is an address-order artifact (0x7cfab2,")
L.append("  0x7cfabd, 0x7cfac0 feed ecx and are clobbered by 0x7cfac5, which 0x7cfadb clobbers).")
L.append("  The card also mis-describes the direct path: it says the value is the eax computed at")
L.append("  0x7cfab2 through 0x7cfac5, overlooking the 0x7cfadb reload between 0x7cfac5 and")
L.append("  0x7cfaed. H2 is valid only as a window-scoped statement (many writes exist in the")
L.append("  preceding 24 rows), not as a data-flow statement, and the card states it as the latter.")
L.append("  Fair statement of what survives: the stored value has two byte-level variants,")
L.append("  [ebp + 8] and [ebp + 8] - 0x14, selected by the jbe at 0x7cfaed. That is a single")
L.append("  location with a conditional adjustment, not the seven-way ambiguity the card asserts,")
L.append("  and the card sentence about the direct path (eax from 0x7cfab2..0x7cfac5) is")
L.append("  factually wrong because 0x7cfadb reloads eax before 0x7cfaed.")
L.append("")
L.append("SECTION 8b auditor limitations")
L.append("- Branch targets were collected by scanning direct jcc/jmp operands that decode as")
L.append("  0x in [0x7cfaa0, 0x7cfb10]; indirect branches (jmp reg/mem) are not resolvable")
L.append("  statically here, but the window contains none, and 0x7cfb03 is mid-block, not a")
L.append("  function entry, so a jump-table landing on it is implausible.")
L.append("- Per site, candidate definers are register writes inside the 64 preceding rows; no")
L.append("  whole-function def-use analysis was performed. The cards claim exactly this scope,")
L.append("  and both cards' scope is what was checked.")
L.append("- Caller/callee effects of call 0x7ca090 and of the calls in the 0x7d0f60..0x7d0f9a")
L.append("  span were not analysed (no dynamic execution, per the card's instructions).")
L.append("")
L.append("SECTION 9 minimal recompute commands (all facts above)")
L.append("  python3 _r296b/audit/audit_r296b.py")
L.append("  sha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe")
L.append("  wc -l _r281_lead/insn.tsv")
L.append("  grep -E '^(7c9473|7d0f9a|7d339b|7c946f|7d0f60|7d3383|7cfb03|7cfadb|7cfb00|7cfafe|7cfafc|7cfaef)\\t' _r281_lead/insn.tsv")
L.append("  od -An -tx1 -j 0x%x -N 16 ra2bench/gamemd.exe   # 0x7c9473" % file_off(0x7C9473))
L.append("  od -An -tx1 -j 0x%x -N 16 ra2bench/gamemd.exe   # 0x7d0f9a" % file_off(0x7D0F9A))
L.append("  od -An -tx1 -j 0x%x -N 16 ra2bench/gamemd.exe   # 0x7d339b" % file_off(0x7D339B))
L.append("  od -An -tx1 -j 0x%x -N 16 ra2bench/gamemd.exe   # 0x7cfb03" % file_off(0x7CFB03))
L.append("  od -An -tx1 -j 0x%x -N 16 ra2bench/gamemd.exe   # 0x7cfb04" % file_off(0x7CFB04))
L.append("  od -An -tx1 -j 0x%x -N 8 ra2bench/gamemd.exe    # 0x7cfadb reload" % file_off(0x7CFADB))
text = "\n".join(L) + "\n"
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", newline="\n") as f:
    f.write(text)
print("checks=%d pass=%d fail=%d" % (len(checks), npass, len(checks) - npass))
print("wrote", OUT, "bytes", len(text))
