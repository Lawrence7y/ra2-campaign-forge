#!/usr/bin/env python3
# R365 lead independent recompute for Card B jmp/push classification.
from __future__ import annotations
import hashlib, json, struct, collections
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench/gamemd.exe"
CB = ROOT / "_r365/cardB"
BM = ROOT / "lead/next_re_20261117_r14/_r364/cardB/base_map.json"
CHECKS: list[tuple[str, bool]] = []
def check(name, ok): CHECKS.append((name, bool(ok)))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

data = EXE.read_bytes(); exe_sha = sha(EXE)
pe = pefile.PE(str(EXE), fast_load=True); ib = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
text = next(s for s in secs if s[0] == ".text")
def off(va):
    rva = va - ib
    for name, r, vs, raw, sz in secs:
        if r <= rva < r + vs and rva < r + sz:
            return raw + rva - r, name
    return None, None
md = Cs(CS_ARCH_X86, CS_MODE_32)
TARGET = 0x7B46F0

card = json.loads((CB / "jmp_tailcall.json").read_text())
check("card verdict H2", card["verdict"] == "H2")
check("exe hash", card["inputs"]["gamemd.exe"]["sha256"] == exe_sha)
check("image base", card["inputs"]["image_base"] == ib)

# Reproduce the exact R364-style target-token scan with 64 KB windows and 4 KB overlap.
hits: dict[int, tuple[str, str]] = {}
seen: set[int] = set()
tokens = [f"{TARGET:08x}", f"{TARGET:x}"]
for start in range(0, text[4], 61440):
    chunk = data[text[3] + start:text[3] + min(start + 65536, text[4])]
    for row in md.disasm_lite(chunk, ib + text[1] + start):
        assert len(row) == 4
        addr, mnem, ops = row[0], row[2], row[3]
        if addr in seen:
            continue
        seen.add(addr)
        if mnem in ("call", "jmp", "push") and any(t in ops.lower() for t in tokens):
            hits[addr] = (mnem, ops)
counts = collections.Counter(v[0] for v in hits.values())
check("total refs 792", len(hits) == card["scan"]["exact_xref_total"] == 792)
check("call 766", counts["call"] == card["scan"]["mnemonic_distribution"]["call"] == 766)
check("jmp 25", counts["jmp"] == card["scan"]["mnemonic_distribution"]["jmp"] == 25)
check("push 1", counts["push"] == card["scan"]["mnemonic_distribution"]["push"] == 1)
check("kind sum", sum(counts.values()) == len(hits))

# Negative controls must be zero under the same scan.
for fake, label in [(TARGET ^ 0xA5A5A5A5, "fake1"), (0xDEADBEEF, "fake2")]:
    n = 0
    toks = [f"{fake:08x}", f"{fake:x}"]
    for start in range(0, text[4], 61440):
        chunk = data[text[3] + start:text[3] + min(start + 65536, text[4])]
        for row in md.disasm_lite(chunk, ib + text[1] + start):
            if row[2] in ("call", "jmp", "push") and any(t in row[3].lower() for t in toks):
                n += 1
    check(label + " zero", n == 0)

# Verify every jmp and push site recorded in the card, byte window, E9/68 encoding and classification.
jmp_sites = card["jmp_sites"]; push_sites = card["push_sites"]
check("25 jmp records", len(jmp_sites) == 25)
check("1 push record", len(push_sites) == 1)
all_sites = jmp_sites + push_sites
for site in all_sites:
    addr = int(site["window_start_va"], 16)
    o, sec = off(addr)
    check("map " + site["window_start_va"], o is not None and sec == ".text")
    if o is None:
        continue
    raw = data[o:o + site["window_len"]]
    check("byte match " + site["window_start_va"], raw.hex() == site["window_bytes_hex"])
    ins = list(md.disasm(raw, addr))
    check("roundtrip " + site["window_start_va"], len(ins) == len(site["instructions"]))
    for a, b in zip(ins, site["instructions"]):
        if a.address != int(b["address"], 16) or a.mnemonic != b["mnemonic"] or a.op_str != b["operands"]:
            check("row match " + b["address"], False)
            break
    else:
        check("rows match " + site["window_start_va"], True)
    # site instruction itself must be present with exact target operand
    idx = site["site_index_in_window"]
    if idx < len(ins):
        site_ins = ins[idx]
        check("target " + site["window_start_va"], site_ins.op_str.strip() == "0x7b46f0")
        if site in jmp_sites:
            check("E9 " + site["window_start_va"], site_ins.mnemonic == "jmp" and site_ins.bytes == b"\xe9" + site_ins.bytes[1:])
        else:
            check("68 " + site["window_start_va"], site_ins.mnemonic == "push" and site_ins.bytes[0] == 0x68)

check("classification counts jmp", card["classification_counts"]["jmp"] == {"isolated_stub_after_return": 1, "thin_thunk_argument_setup": 24})
check("classification counts push", card["classification_counts"]["push"] == {"data_like_immediate_argument_to_other_call": 1})
check("provenance hash", card["provenance"]["sha256"] == sha(BM))
check("provenance totals", card["provenance"]["scan_totals_agree"] is True)
for k, v in card["self_tests"].items():
    check("card self test " + k, v is True) if k != "map_reject_va" else check("card self test " + k, v == "007e1000")
check("all tests flag", card["all_tests_pass"] is True)

fails = [n for n, ok in CHECKS if not ok]
out = ["R365 LEAD INDEPENDENT RECOMPUTE - CARD B JMP/PUSH", 
       "CHECKS %d PASS %d FAIL %d" % (len(CHECKS), len(CHECKS) - len(fails), len(fails)),
       "sha gamemd=" + exe_sha,
       "distribution=" + json.dumps(dict(counts), sort_keys=True)]
out += [("PASS " if ok else "FAIL ") + n for n, ok in CHECKS]
out.append("FAILURES " + json.dumps(fails))
(CB.parent / "lead/lead_recompute_cardB.txt").write_text("\n".join(out) + "\n")
print("\n".join(out[:6]))
raise SystemExit(1 if fails else 0)
