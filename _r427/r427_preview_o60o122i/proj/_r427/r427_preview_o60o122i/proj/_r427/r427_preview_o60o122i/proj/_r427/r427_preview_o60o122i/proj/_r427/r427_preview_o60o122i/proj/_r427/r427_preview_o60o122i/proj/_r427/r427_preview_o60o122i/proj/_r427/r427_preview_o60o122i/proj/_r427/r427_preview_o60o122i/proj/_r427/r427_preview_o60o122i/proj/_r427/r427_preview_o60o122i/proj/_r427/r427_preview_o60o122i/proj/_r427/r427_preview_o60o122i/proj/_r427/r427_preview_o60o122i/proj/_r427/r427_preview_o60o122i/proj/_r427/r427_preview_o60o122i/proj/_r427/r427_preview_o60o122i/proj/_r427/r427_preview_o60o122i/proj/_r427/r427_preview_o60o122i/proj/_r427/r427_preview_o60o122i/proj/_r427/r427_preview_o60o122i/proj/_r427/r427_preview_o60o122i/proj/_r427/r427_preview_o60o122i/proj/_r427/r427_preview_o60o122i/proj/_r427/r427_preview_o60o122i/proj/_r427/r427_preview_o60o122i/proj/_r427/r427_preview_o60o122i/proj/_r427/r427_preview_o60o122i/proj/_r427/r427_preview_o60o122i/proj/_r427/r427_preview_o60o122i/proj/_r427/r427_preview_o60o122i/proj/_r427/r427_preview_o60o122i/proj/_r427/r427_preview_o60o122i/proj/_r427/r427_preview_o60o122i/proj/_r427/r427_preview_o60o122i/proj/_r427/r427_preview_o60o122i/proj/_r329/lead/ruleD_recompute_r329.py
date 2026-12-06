#!/usr/bin/env python3
import hashlib, os, re, bisect, sys
BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
NEG = os.environ.get("R329_NEG", "0") == "1"
results = []
def chk(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS" if ok else "FAIL"), name, detail)
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
def load_rows():
    rows = []
    parses = 0
    with open(TSV, "rb") as fh:
        for raw in fh:
            parts = raw.rstrip(b"\n").split(b"\t")
            if len(parts) < 4:
                parses += 1
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                parses += 1
                continue
            rows.append((addr, parts[1].decode(), parts[2].decode(), parts[3].decode()))
    return rows, parses
rows, parses = load_rows()
by_addr = {r[0]: r for r in rows}
index = {r[0]: i for i, r in enumerate(rows)}
rets = [i for i, r in enumerate(rows) if r[2].lower() == "ret"]
ret_indices = rets
def owner(addr):
    i = index[addr]
    left_i = bisect.bisect_right(ret_indices, i) - 1
    right_i = bisect.bisect_left(ret_indices, i)
    if left_i < 0 or right_i >= len(ret_indices):
        raise IndexError("no bounded ret pair for %x" % addr)
    left = ret_indices[left_i]
    right = ret_indices[right_i]
    return rows[left][0], rows[right][0]
def text_of(path):
    return open(path, encoding="utf-8").read()
exec_files = [
    "_r329/a/evidence.py", "_r329/a/result.txt", "_r329/a/SUMMARY_A.md",
    "_r329/b/evidence.py", "_r329/b/result.txt", "_r329/b/SUMMARY_B.md",
]
audit_files = ["_r329/audit/evidence.py", "_r329/audit/result.txt", "_r329/audit/AUDIT.md"]
chk("corpus hash", sha256(TSV) == EXP_TSV and not NEG, sha256(TSV))
chk("PE hash", sha256(PE) == EXP_PE, sha256(PE))
chk("row count", len(rows) == 1392706, str(len(rows)))
chk("parse failures", parses == 0, str(parses))
positive = {
    0x7d48de: "8b0da4cb8700", 0x7d4b96: "8b0da4cb8700", 0x7d5a32: "8b0da4cb8700",
    0x7d4b2c: "836402fc00", 0x7d4b46: "890f", 0x7d5971: "836439fc00",
}
for addr, expected in positive.items():
    row = by_addr.get(addr)
    chk("positive %x" % addr, bool(row and row[1] == expected), row[1] if row else "absent")
for addr in (0x7d48df, 0x7d4b97, 0x7d5a33, 0x7d4b2d, 0x7d4b47, 0x7d5972):
    chk("fake %x absent" % addr, addr not in by_addr)
for token in ("0x87cb99", "0x87cb9d", "0x87cba5"):
    count = sum(1 for r in rows if token in r[3])
    chk("negative token %s" % token, count == 0, str(count))
expected_owners = {
    0x7d48de: (0x7d482b, 0x7d4974), 0x7d4b96: (0x7d4b91, 0x7d4bce),
    0x7d5a32: (0x7d5a2d, 0x7d5a67),
}
for addr, expected in expected_owners.items():
    chk("owner %x" % addr, owner(addr) == expected, "%x %x" % owner(addr))
field_rows = {
    0x7d488d: ("cmp", "dword ptr [esi + 0x50], edi"),
    0x7d48a0: ("mov", "dword ptr [esi + 0x50], eax"),
    0x7d48e4: ("mov", "edx, dword ptr [esi + 0x50]"),
    0x7d48ed: ("lea", "ecx, [edx + ecx*4]"),
    0x7d48f0: ("cmp", "eax, ecx"),
    0x7d4b26: ("mov", "edx, dword ptr [esi + 0x50]"),
    0x7d596b: ("mov", "edi, dword ptr [esi + 0x50]"),
}
for addr, (mnemonic, operands) in field_rows.items():
    row = by_addr.get(addr)
    chk("field row %x" % addr, bool(row and row[2] == mnemonic and row[3] == operands),
        "%s %s" % (row[2], row[3]) if row else "absent")
for lo, hi, expected in ((0x7d4a10, 0x7d4b91, 2), (0x7d58f0, 0x7d5a2d, 2)):
    count = sum(1 for r in rows if lo <= r[0] <= hi and ("0x50]" in r[3] or "+ 0x50" in r[3]))
    chk("field50 count %x" % lo, count == expected, str(count))
count_readers = (0x7d48de, 0x7d4b96, 0x7d5a32)
capacity_compares = 0
for addr in count_readers:
    left, right = owner(addr)
    for r in rows:
        if not (left <= r[0] <= right and r[2].lower() in ("cmp", "test")):
            continue
        if re.search(r"\+ 0x50\]", r[3]) and not r[3].strip().lower().startswith("dword ptr [") and ("ecx" in r[3] or "edx" in r[3] or "edi" in r[3]):
            capacity_compares += 1
chk("count vs field50 compares", capacity_compares == 0, str(capacity_compares))
def word50_stores(lo, hi):
    return [r for r in rows if lo <= r[0] <= hi and r[2].lower() in ("mov", "and", "or", "add", "sub", "xor")
            and re.search(r"dword ptr \[[^]]+\+ 0x50\]", r[3].split(",", 1)[0])]
chk("owner word50 stores", len(word50_stores(0x7d4a10, 0x7d4b91)) + len(word50_stores(0x7d58f0, 0x7d5a2d)) == 0)
for rel in exec_files + audit_files:
    path = BASE + "/" + rel
    data = open(path, "rb").read()
    chk("hygiene %s" % rel, os.path.exists(path) and data.count(b"\r") == 0 and b"`" not in data,
        "bytes %d CR %d backticks %d" % (len(data), data.count(b"\r"), data.count(b"`")))
a_summary = text_of(BASE + "/_r329/a/SUMMARY_A.md")
b_summary = text_of(BASE + "/_r329/b/SUMMARY_B.md")
audit = text_of(BASE + "/_r329/audit/AUDIT.md")
chk("A verdict H2", "VERDICT = H2" in a_summary or "Verdict: H2" in a_summary or "Verdict: **H2**" in a_summary)
chk("B verdict H1", bool(re.search(r"^## Verdict\s*\n+\s*\**H1\**\.", b_summary, re.M)))
for claim in ("A1", "A2", "A3", "B1", "B2", "B3"):
    chk("audit claim %s AGREE" % claim, claim in audit and "AGREE" in audit)
chk("audit tally", "AGREE 6, DISAGREE 0, UNSUPPORTED 0" in audit)
passed = sum(1 for _, ok, _ in results if ok)
print("SUMMARY", passed, "/", len(results))
if NEG:
    print("NEGATIVE_CONTROL intentional flipped checks: corpus hash and audit hygiene")
    sys.exit(0 if not all(ok for name, ok, _ in results if name in ("corpus hash", "hygiene _r329/audit/AUDIT.md")) else 1)
sys.exit(0 if passed == len(results) else 1)
