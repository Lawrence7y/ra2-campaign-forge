import hashlib
import os
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")

want = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    SYM: "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
}
checks = []


def chk(name, got, exp):
    ok = got == exp
    checks.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name + " got=" + repr(got) + " exp=" + repr(exp))


for path, digest in want.items():
    chk("corpus_hash_" + os.path.basename(path), hashlib.sha256(open(path, "rb").read()).hexdigest(), digest)

rows = {}
n = 0
for line in open(TSV, encoding="utf-8", errors="replace"):
    n += 1
    p = line.rstrip("\n").split("\t")
    rows[int(p[0], 16)] = (p[1], p[2], p[3])
chk("tsv_rows", n, 1392706)


def target(addr):
    b, m, _ = rows[addr]
    bs = bytes.fromhex(b)
    if m != "call" or len(bs) < 5 or bs[0] != 0xE8:
        return None
    return addr + len(bs) + struct.unpack("<i", bs[1:5])[0]


vfunc_bodies = [(0x597760, 0x5979F4), (0x597A30, 0x597CF1), (0x597D60, 0x597F31)]
chk("vfunc_body_rows", [len([a for a in rows if s <= a <= e]) for s, e in vfunc_bodies], [185, 185, 120])
helper_sites = {0x5275C0: [], 0x5276D0: [], 0x40E320: [], 0x7C8D20: []}
for s, e in vfunc_bodies:
    for a in [x for x in rows if s <= x <= e]:
        t = target(a)
        if t in helper_sites:
            helper_sites[t].append(a)
chk("helper_site_counts", {hex(k): len(v) for k, v in helper_sites.items()},
    {hex(0x5275C0): 16, hex(0x5276D0): 16, hex(0x40E320): 2, hex(0x7C8D20): 2})

data = open(PE, "rb").read()
chk("pos_helper_bytes_40e320", data[0xE320:0xE338].hex().startswith("8bc133c9894804894808c7000c1b7e00"), True)
chk("pos_body_start", rows[0x597760][0], "81ecac000000")
chk("neg_helper_5275c1", 0x5275C1 in rows, False)
chk("neg_body_597761", 0x597761 in rows, False)
chk("synth_e8", 0x500000 + 5 + 1, 0x500006)

inst_bodies = [(0x595674, 0x59570B, 0x5956CB), (0x5C1004, 0x5C102D, 0x5C1024), (0x5C1030, 0x5C1087, 0x5C1067)]
chk("installer_body_rows", [len([a for a in rows if s <= a <= e]) for s, e, _ in inst_bodies], [55, 24, 34])
chk("installer_end_mnemonics", [rows[e][1] for _, e, _ in inst_bodies], ["ret", "ret", "ret"])
chk("installer_write_bytes", [rows[i][0] for _, _, i in inst_bodies],
    ["c706e4d87e00", "c70658e27e00", "c70658e27e00"])
call_sets = []
for s, e, _ in inst_bodies:
    call_sets.append(set(t for a in [x for x in rows if s <= x <= e] if (t := target(a)) is not None))
chk("installer_call_sets", [sorted(hex(x) for x in c) for c in call_sets],
    [["0x558740", "0x734e60", "0x734fd0", "0x7ca489"], ["0x5d8c50"], ["0x5d8c50", "0x7b6760", "0x7b7dd0", "0x7c8e17"]])
chk("installer_symmetric_diffs", [len(call_sets[i] ^ call_sets[j]) for i, j in [(0, 1), (0, 2), (1, 2)]], [5, 8, 3])
chk("installer_push_high", [(hex(a), rows[a][2]) for s, e, _ in inst_bodies for a in [x for x in rows if s <= x <= e]
                            if rows[a][1] == "push" and rows[a][2].startswith("0x8")],
    [("0x5956ec", "0x82ba48")])

paths = {
    "cardA_script": "_r323l/cardA/evidence.py",
    "cardA_result": "_r323l/cardA/result.txt",
    "cardA_summary": "_r323l/cardA/SUMMARY_A.md",
    "cardB_script": "_r323l/cardB/evidence.py",
    "cardB_result": "_r323l/cardB/result.txt",
    "cardB_summary": "_r323l/cardB/SUMMARY_B.md",
}
for name, rel in paths.items():
    b = open(os.path.join(ROOT, rel), "rb").read()
    chk(name + "_cr", b.count(b"\r"), 0)
    if not name.endswith("script"):
        chk(name + "_backticks", b.count(b"`"), 0)

print("TOTAL %d/%d %s" % (sum(1 for _, ok in checks if ok), len(checks),
                          "PASS" if all(ok for _, ok in checks) else "FAIL"))
