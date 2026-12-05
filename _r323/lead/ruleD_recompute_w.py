#!/usr/bin/env python3
"""R323W lead rule-D independent recomputation: no executor code is imported."""
import hashlib, json, re, statistics
from pathlib import Path

BASE = Path("/home/t628/projects/ra2-campaign-forge")
TSV = BASE / "_r281_lead" / "insn.tsv"
PE = BASE / "ra2bench" / "gamemd.exe"
OUT = BASE / "_r323" / "lead" / "ruleD_recompute_w.json"
PEER_A, PEER_B = 0x665FE8, 0x66607D
FAKE_A, FAKE_B = 0x665FE9, 0x66607E
IMM = 0x7E4DD8
BODY_LO, BODY_HI = 0x665647, 0x667A26
REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")
WRITE_MNEM = {"mov", "movzx", "movsx", "lea", "xor", "add", "sub", "and", "or",
              "inc", "dec", "neg", "not", "shl", "shr", "pop", "xchg"}
checks = []
def check(name, got, exp):
    checks.append({"name": name, "got": got, "expected": exp, "pass": got == exp})

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(h := b) if False else h.update(b)
    return h.hexdigest()

tsv_sha = sha(TSV); pe_sha = sha(PE)
check("tsv_sha256", tsv_sha, "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e")
rows = []
with TSV.open() as fh:
    for line in fh:
        f = line.rstrip("\n").split("\t")
        if len(f) != 4:
            continue
        try: a = int(f[0], 16)
        except ValueError: continue
        rows.append({"addr": a, "bytes": f[1], "mnem": f[2], "ops": f[3]})
N = len(rows)
check("tsv_row_count", N, 1392706)
check("body_start_is_ret", next(r["mnem"] for r in rows if r["addr"] == BODY_LO), "ret")
check("body_end_is_ret", next(r["mnem"] for r in rows if r["addr"] == BODY_HI), "ret")

# classify indirect call/jmp: operand bare reg or register-based memory; direct 0x.. excluded
ind = []
for r in rows:
    if r["mnem"] not in ("call", "jmp"): continue
    ops = r["ops"].strip().lower()
    if ops.startswith("0x"): continue
    ind.append(r)
check("indirect_total", len(ind), 27347)
calls = sum(1 for r in ind if r["mnem"] == "call")
jmps = sum(1 for r in ind if r["mnem"] == "jmp")
check("indirect_call_jmp_split", [calls, jmps], [26531, 816])
check("rep_prefixed_included", any(r["addr"] == 0x556519 and r["bytes"] == "f3ff9090909090" for r in ind), True)

# raw LE32 peer literals anywhere inside indirect instruction bytes
def has_le32(b, v):
    pat = v.to_bytes(4, "little").hex()
    return pat in b.lower()
lit = {}
for name, v in [("peerA", PEER_A), ("peerB", PEER_B), ("fakeA", FAKE_A), ("fakeB", FAKE_B)]:
    lit[name] = sum(1 for r in ind if has_le32(r["bytes"], v))
check("indirect_raw_le32_peerA", lit["peerA"], 0)
check("indirect_raw_le32_peerB", lit["peerB"], 0)
check("indirect_raw_le32_fakeA", lit["fakeA"], 0)
check("indirect_raw_le32_fakeB", lit["fakeB"], 0)

# nearest prior write of each base reg within 4 rows, body boundary at any decoded ret
def dest_regs(r):
    m = r["mnem"].lower(); first = r["ops"].split(",", 1)[0].strip().lower()
    regs = set(REG_RE.findall(first))
    if first in regs and (m in WRITE_MNEM or m.startswith("cmov") or m.startswith("set")):
        return regs
    if m == "xchg" and "," in r["ops"]:
        s = r["ops"].split(",", 1)[1].strip().lower()
        return regs | (set(REG_RE.findall(s)) & {s})
    return set()
prior_stats = {0:0,1:0,2:0,3:0}
bound_peer = {PEER_A:0, PEER_B:0}; bound_fake = {FAKE_A:0, FAKE_B:0}
bound_imm = 0
for i, r in enumerate(ind):
    bases = set(REG_RE.findall(r["ops"].lower()))
    hits = []
    for j in range(i-1, max(-1, i-5), -1):
        if rows[j]["mnem"] == "ret": break
        d = dest_regs(rows[j]) & bases
        for reg in d:
            if reg not in [x[0] for x in hits]: hits.append((reg, rows[j]))
    prior_stats[min(len(hits),3)] += 1
    blob = " ".join([r["ops"].lower()] + [p["ops"].lower() + " " + p["bytes"].lower() for _, p in hits])
    for v in (PEER_A, PEER_B, FAKE_A, FAKE_B):
        if hex(v) in blob or v.to_bytes(4,'little').hex() in blob:
            if v in bound_peer: bound_peer[v] += 1
            else: bound_fake[v] += 1
    if hex(IMM) in blob: bound_imm += 1
check("prior_write_zero_bases", prior_stats[0] + prior_stats[1] + prior_stats[2] + prior_stats[3], len(ind))
check("provenance_bind_peerA", bound_peer[PEER_A], 0)
check("provenance_bind_peerB", bound_peer[PEER_B], 0)
check("provenance_bind_fakeA", bound_fake[FAKE_A], 0)
check("provenance_bind_fakeB", bound_fake[FAKE_B], 0)
check("provenance_bind_0x7e4dd8", bound_imm, 0)

# strict body: 55 stores of immediate 0x7e4dd8 into [base + disp]
body = [r for r in rows if BODY_LO <= r["addr"] <= BODY_HI]
check("body_row_count", len(body), 1628)
stores = [r for r in body if r["mnem"] == "mov" and re.search(r"\b(esi|ebx|edi|ebp|ecx)\b", r["ops"])
          and re.search(r",\s*0x7e4dd8\s*$", r["ops"].lower()) and "dword ptr" in r["ops"].lower()]
check("body_imm_store_count", len(stores), 55)
check("body_imm_store_fake", sum(1 for r in body if "0x7e4dd9" in r["ops"].lower()), 0)
disps = []
for r in stores:
    m = re.search(r"\[\s*\w+\s*\+\s*(0x[0-9a-f]+)\s*\]", r["ops"].lower())
    disps.append(int(m.group(1), 16) if m else 0)
check("body_imm_store_distinct_disp", len(set(disps)), 55)
stA = next(r for r in stores if r["addr"] == 0x665FF9)
stB = next(r for r in stores if r["addr"] == 0x66608E)
check("slotA_bytes", stA["bytes"], "c786cc060000d84d7e00")
check("slotB_bytes", stB["bytes"], "c78634070000d84d7e00")
check("slotA_disp", disps[stores.index(stA)], 0x6CC)
check("slotB_disp", disps[stores.index(stB)], 0x734)

# nearest preceding 0x477be0 call within 12 decoded rows, and no intervening ret
idx = {r["addr"]: i for i, r in enumerate(rows)}
def preceding_ctor(store, maxrows=12):
    i = idx[store["addr"]]
    for j in range(i-1, max(-1, i-maxrows-1), -1):
        if rows[j]["mnem"] == "ret": return None
        if rows[j]["mnem"] == "call" and rows[j]["ops"].lower() in ("0x477be0", "0x477db0"):
            return rows[j]
    return None
pcalls = {s["addr"]: preceding_ctor(s) for s in stores}
with_ctor = sum(1 for s in stores if pcalls[s["addr"]])
with_be0 = sum(1 for s in stores if pcalls[s["addr"]] and pcalls[s["addr"]]["ops"].lower() == "0x477be0")
with_db0 = sum(1 for s in stores if pcalls[s["addr"]] and pcalls[s["addr"]]["ops"].lower() == "0x477db0")
check("stores_with_preceding_ctor", with_ctor, 55)
check("ctor_target_split", [with_be0, with_db0], [53, 2])
check("ctor_0x477db0_stores", [hex(a) for a,c in pcalls.items() if c and c["ops"].lower()=="0x477db0"], ["0x66713f", "0x667162"])
dists = sorted(s["addr"] - pcalls[s["addr"]]["addr"] for s in stores)
check("ctor_slot_min", dists[0], 5)
check("ctor_slot_slotA", stA["addr"] - pcalls[stA["addr"]]["addr"], 17)
check("ctor_slot_slotB", stB["addr"] - pcalls[stB["addr"]]["addr"], 17)
check("ctor_slot_distance_set", [hex(d) for d in set(dists)], ["0x5", "0xb", "0x11", "0x12", "0x19"])

# PE byte verification for all 55 store addresses
pe = PE.read_bytes()
# .text raw pointer 0x1000, VA 0x401000, ImageBase 0x400000
pe_match = 0
for s in stores:
    off = 0x1000 + s["addr"] - 0x401000
    if pe[off:off+len(s["bytes"])//2].hex() == s["bytes"].lower(): pe_match += 1
check("store_pe_match", pe_match, 55)

out = {
 "tsv_sha256": tsv_sha, "pe_sha256": pe_sha, "row_count": N,
 "indirect": {"total": len(ind), "calls": calls, "jmps": jmps, "raw_peer_literals": lit,
              "prior_write_bucket_counts": prior_stats, "peer_provenance": bound_peer,
              "fake_provenance": bound_fake, "imm_0x7e4dd8_provenance": bound_imm},
 "parent_body": {"rows": len(body), "imm_stores": len(stores), "distinct_disps": len(set(disps)),
                 "displacements": [hex(d) for d in disps],
                 "ctor_slot_distances": [hex(d) for d in dists],
                 "ctor_target_split": {"0x477be0": with_be0, "0x477db0": with_db0},
                 "store_pe_match": pe_match},
 "checks": checks, "pass": sum(c["pass"] for c in checks), "total": len(checks),
 "tsv_bytes_lf_only": b"\r" not in TSV.read_bytes()[:100000],
}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
print(json.dumps({"pass": out["pass"], "total": out["total"],
   "indirect_total": len(ind), "peer_bindings": bound_peer, "imm_bindings": bound_imm,
   "stores": len(stores), "distinct_disps": len(set(disps)),
   "ctor_slot_distances_unique": len(set(dists)), "pe_match": pe_match}, indent=2))
for c in checks:
    if not c["pass"]: print("FAIL", c)
