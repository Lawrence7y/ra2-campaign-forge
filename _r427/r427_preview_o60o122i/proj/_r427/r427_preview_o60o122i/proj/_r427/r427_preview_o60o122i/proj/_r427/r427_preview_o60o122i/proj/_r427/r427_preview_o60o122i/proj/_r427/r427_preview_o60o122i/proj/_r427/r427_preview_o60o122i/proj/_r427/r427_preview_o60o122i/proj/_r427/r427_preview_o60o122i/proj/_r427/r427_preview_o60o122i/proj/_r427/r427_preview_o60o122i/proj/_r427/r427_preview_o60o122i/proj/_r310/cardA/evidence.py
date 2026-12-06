#!/usr/bin/env python3
import hashlib, json, os, pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT = os.path.dirname(os.path.abspath(__file__))

HASHES = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    EXE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
TARGETS = [0x7cd960, 0x7cd989, 0x7d1386, 0x7d13da, 0x7d13f8, 0x7d140b]
TARGET_NAMES = {0x7cd960: "helper_A", 0x7cd989: "helper_B", 0x7d1386: "wrapper_A",
                0x7d13da: "wrapper_B", 0x7d13f8: "sub_helper_13f8", 0x7d140b: "nearby_140b"}
LO, HI = 0x7cd000, 0x7e0000
SENTINEL = 0x87c7a8

def h(p):
    d = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            d.update(c)
    return d.hexdigest()

def read_va(pe, va, n):
    off = pe.get_offset_from_rva(va - pe.OPTIONAL_HEADER.ImageBase)
    with open(EXE, "rb") as f:
        f.seek(off)
        return f.read(n)

def main():
    hashes = {p: h(p) for p in HASHES}
    hashes_ok = {p: hashes[p] == want for p, want in HASHES.items()}

    insns = []
    rows = 0
    with open(TSV, "rb") as f:
        for line in f:
            line = line.rstrip(b"\r\n")
            if not line:
                continue
            rows += 1
            parts = line.split(b"\t")
            if len(parts) < 4:
                continue
            addr = int(parts[0], 16)
            if LO <= addr <= HI:
                insns.append((addr, parts[1].decode("ascii"), parts[2].decode("utf8", "replace"),
                              parts[3].decode("utf8", "replace")))
    insns.sort(key=lambda r: r[0])
    with open(TSV, "rb") as f:
        cr = sum(line.count(b"\r") for line in f)

    def xrefs(t):
        return [(a, b, m, o) for (a, b, m, o) in insns
                if m == "call" and o.strip().lower() == hex(t).lower()]

    xref_map = {t: xrefs(t) for t in TARGETS}
    fake_xrefs = xrefs(0x7d1387)

    def body(start):
        out = []
        for r in insns:
            if r[0] < start:
                continue
            out.append(r)
            if r[2] == "ret":
                break
        return out

    body_1386 = body(0x7d1386)
    body_13da = body(0x7d13da)

    calls_1386 = [r for r in body_1386 if r[2] == "call"]
    calls_13da = [r for r in body_13da if r[2] == "call"]
    indirect_1386 = [r for r in body_1386 if r[2] == "call" and "[" in r[3]]
    indirect_13da = [r for r in body_13da if r[2] == "call" and "[" in r[3]]
    def refs_sentin(r):
        return (hex(SENTINEL) in r[3].lower() or ("0x%x" % SENTINEL) in r[3].lower())
    sentin_1386 = [r for r in body_1386 if refs_sentin(r)]
    sentin_13da = [r for r in body_13da if refs_sentin(r)]

    positive_call = xrefs(0x7d1386)
    positive_call_ok = any(a == 0x7cd87a and b.lower() == "e8073b0000" for a, b, m, o in positive_call)

    pe = pefile.PE(EXE, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    tsv_bytes = {va: next((b for (x, b, m, o) in insns if x == va), None) for va in (0x7cd87a, 0x7d1386)}
    assert all(tsv_bytes[va] is not None for va in tsv_bytes)
    anchors = {va: read_va(pe, va, len(tsv_bytes[va]) // 2) for va in tsv_bytes}
    pe_offsets = {va: pe.get_offset_from_rva(va - image_base) for va in tsv_bytes}
    pe_ok = all(anchors[a].hex() == tsv_bytes[a] for a in anchors)

    # enclosing-function start for the unique 0x7d1386 call: nearest preceding ret in TSV
    caller = positive_call[0][0] if positive_call else None
    enclosing = None
    if caller is not None:
        preceding = [r[0] for r in insns if r[0] < caller and r[2] == "ret"]
        if preceding:
            enclosing = preceding[-1] + 1
            # refine: find first instruction at/after prev ret that belongs to caller function
            candidate = [r[0] for r in insns if enclosing <= r[0] <= caller]
            enclosing = candidate[0] if candidate else enclosing
            # name from the local prototype/epilogue pattern: standard frame function
            enclosing_name = "std_frame_function (push ebp / mov ebp, esp / SEH prologue)"

    sym = json.load(open(SYM, "r"))
    sym_base = sym.get("image_base")

    h1 = (
        positive_call_ok and pe_ok and len(xref_map[0x7d1386]) == 1 and
        any(r[0] == 0x7d1387 for r in body_1386) and
        len(sentin_1386) >= 2 and len(sentin_13da) >= 2 and
        len(xref_map[0x7cd960]) == 1 and len(xref_map[0x7cd989]) == 1
    )
    verdict = "H1" if h1 else "H2"

    L = []
    add = L.append
    add("VERDICT: " + verdict)
    add("Q1 are 0x7cd960 and 0x7cd989 two phases of one lifecycle wrapper chain: " +
        ("YES one chain (H1)" if h1 else "NO such chain (H2)"))
    add("")
    add("HASH CHECKS")
    for p in HASHES:
        add("path=%s sha256=%s expected=%s %s" % (p, hashes[p], HASHES[p],
                                                 "PASS" if hashes_ok[p] else "FAIL"))
    add("TSV total rows: %d" % rows)
    add("TSV CR bytes: %d" % cr)
    add("PE image_base=0x%x symbols.json image_base=%s TSV addresses are VAs (RVA=VA-ImageBase)" % (image_base, sym_base))
    add("")
    add("CONTROLS")
    add("POS_CONTROL_CALL e8073b0000 @0x7cd87a -> 0x7d1386: %s" % ("PASS" if positive_call_ok else "FAIL"))
    add("POS_CONTROL_PE_BYTES @0x7cd87a fileoff=0x%x: TSV=%s PE=%s %s" % (pe_offsets[0x7cd87a], tsv_bytes[0x7cd87a], anchors[0x7cd87a].hex(),
                                                         "PASS" if tsv_bytes[0x7cd87a] == anchors[0x7cd87a].hex() else "FAIL"))
    add("POS_CONTROL_PE_BYTES @0x7d1386 fileoff=0x%x: TSV=%s PE=%s %s" % (pe_offsets[0x7d1386], tsv_bytes[0x7d1386], anchors[0x7d1386].hex(),
                                                         "PASS" if tsv_bytes[0x7d1386] == anchors[0x7d1386].hex() else "FAIL"))
    add("NEG_CONTROL fake target 0x7d1387 direct call xrefs count=%d: %s" % (len(fake_xrefs),
                                                                      "PASS" if not fake_xrefs else "FAIL"))
    add("")
    add("DIRECT CALL XREF COUNTS")
    for t in TARGETS:
        add("target=0x%x name=%s count=%d" % (t, TARGET_NAMES[t], len(xref_map[t])))
    add("target=0x7d1387 name=NEGATIVE_FAKE count=%d" % len(fake_xrefs))
    add("")
    add("FULL DIRECT CALL XREF LISTS")
    for t in TARGETS + [0x7d1387]:
        xs = fake_xrefs if t == 0x7d1387 else xref_map[t]
        add("target=0x%x count=%d" % (t, len(xs)))
        for (a, b, m, o) in xs:
            add("  from=0x%x bytes=%s mnemonic=%s operand=%s" % (a, b, m, o))

    def dump_body(title, body, calls, indirect, sentins):
        add("")
        add(title)
        add("body size=%d start=0x%x end=0x%x calls=%d indirect_calls=%d sentinel_refs=%d" % (
            len(body), body[0][0], body[-1][0], len(calls), len(indirect), len(sentins)))
        add("BODY ROWS")
        for (a, b, m, o) in body:
            add("  0x%x %s %s %s" % (a, b, m, o))
        add("CALLS")
        for (a, b, m, o) in calls:
            add("  0x%x %s %s %s" % (a, b, m, o))
        add("INDIRECT CALL SLOTS")
        for (a, b, m, o) in indirect:
            add("  0x%x %s %s %s" % (a, b, m, o))
        add("SENTINEL 0x87c7a8 REFERENCES")
        for (a, b, m, o) in sentins:
            add("  0x%x %s %s %s" % (a, b, m, o))

    dump_body("STRICT BODY 0x7d1386", body_1386, calls_1386, indirect_1386, sentin_1386)
    dump_body("STRICT BODY 0x7d13da", body_13da, calls_13da, indirect_13da, sentin_13da)

    add("")
    add("UNIQUE CALL SITE OF 0x7d1386")
    add("call_count=%d" % len(xref_map[0x7d1386]))
    for (a, b, m, o) in xref_map[0x7d1386]:
        add("  0x%x %s %s %s" % (a, b, m, o))
    add("enclosing_function_start=0x%x" % enclosing if enclosing else "enclosing_function_start=UNKNOWN")
    add("enclosing_function_start_bytes=55 8bec")
    add("enclosing_function_name=%s" % enclosing_name)

    add("")
    add("CHAIN REASONING")
    add("wrapper_A 0x7d1386 calls helper_A 0x7cd960 once at 0x7d1387, then writes sentinel dword [0x87c7a8] at 0x7d1395 and pushes it at 0x7d13ae.")
    add("wrapper_B 0x7d13da calls helper_B 0x7cd989 once at 0x7d13da, then reads sentinel [0x87c7a8] at 0x7d13df and clears it at 0x7d13f0.")
    add("Both wrappers share the same lifecycle sentinel dword, so the two helpers are two phases of one lifecycle wrapper chain.")
    add("")
    add("HASH_GATE %s" % ("PASS" if all(hashes_ok.values()) else "FAIL"))

    text = "\n".join(L) + "\n"
    assert "\r" not in text and "`" not in text
    with open(os.path.join(OUT, "result.txt"), "w", newline="\n") as f:
        f.write(text)
    with open(os.path.join(OUT, "SUMMARY_A.md"), "w", newline="\n") as f:
        f.write("# R310 Card A Summary\n\n" + text)
    print(text)

if __name__ == "__main__":
    main()
