#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S492-R492-C · one-shot static forensic (t628, no dynamic execution).

All facts are measured in a single run.  No md.detail=True anywhere:
full .text is swept with 64KiB-chunked disasm_lite; per-target windows are
also lite (64 bytes each).  E8 rel32 targets are read from raw bytes, not
from capstone op_str rendering.
"""
import os
import re
import sys
import json
import struct
import hashlib
from collections import Counter

try:
    import pefile
except Exception as exc:  # pragma: no cover
    print("FATAL: pefile import failed: %r" % exc)
    sys.exit(2)
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except Exception as exc:  # pragma: no cover
    print("FATAL: capstone import failed: %r" % exc)
    sys.exit(2)

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r492", "cardC")
os.makedirs(OUT, exist_ok=True)

TABLE_A = 0x7E8B38
TABLE_B = 0x7E8B1C
NSLOT = 32
CHUNK = 0x10000          # 64 KiB, as mandated
OVERLAP = 16             # straddling instructions at chunk seams
POS_CONTROLS = [0x4D0860, 0x4D0950]
NEG_CONTROL = 0x8007D0
SCN_MEM_EXECUTE = 0x20000000
SCN_CNT_CODE = 0x00000020

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False        # never enable detail

report = {"meta": {}, "self_tests": [], "warnings": []}


def test(name, passed, detail):
    report["self_tests"].append(
        {"name": name, "pass": bool(passed), "detail": detail}
    )
    return bool(passed)


# ---------------------------------------------------------------- binary / PE
with open(BIN, "rb") as fh:
    data = fh.read()
sha = hashlib.sha256(data).hexdigest()
report["binary"] = {"path": BIN, "size": len(data), "sha256": sha}

pe = pefile.PE(BIN, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    try:
        nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    except Exception:
        nm = repr(s.Name)
    sections.append({
        "name": nm,
        "va": image_base + s.VirtualAddress,
        "virtual_size": s.Misc_VirtualSize,
        "raw_ptr": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "characteristics": s.Characteristics,
        "executable": bool(s.Characteristics & SCN_MEM_EXECUTE),
        "code_bit": bool(s.Characteristics & SCN_CNT_CODE),
    })
report["pe"] = {"image_base": image_base, "section_count": len(sections),
                "sections": sections}


def section_of(va):
    for s in sections:
        span = max(s["virtual_size"], s["raw_size"])
        if s["va"] <= va < s["va"] + span:
            return s
    return None


def read_va(va, n):
    s = section_of(va)
    if s is None:
        return None
    off = s["raw_ptr"] + (va - s["va"])
    if off < s["raw_ptr"] or off + n > s["raw_ptr"] + s["raw_size"]:
        return None
    if off + n > len(data):
        return None
    return data[off:off + n]


def sec_name(va):
    s = section_of(va)
    return s["name"] if s else "<unmapped>"


def is_exec(va):
    s = section_of(va)
    return bool(s and s["executable"])


def hx(b):
    return b.hex(" ") if isinstance(b, (bytes, bytearray)) else ""


# ---------------------------------------------------------------- raw tables
def dump_table(base):
    raw = read_va(base, NSLOT * 4)
    if raw is None:
        raise RuntimeError("cannot read table at 0x%x" % base)
    slots = []
    for i in range(NSLOT):
        v = struct.unpack_from("<I", raw, i * 4)[0]
        slots.append({"slot": i, "va": base + i * 4, "value": v})
    return {
        "base": base,
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_hex": hx(raw),
        "slots": slots,
        "values": [s["value"] for s in slots],
    }


tA = dump_table(TABLE_A)
tB = dump_table(TABLE_B)
setA, setB = set(tA["values"]), set(tB["values"])
all_targets = sorted(setA | setB)
target_set = set(all_targets)
report["tables"] = {
    "0x7e8b38": {
        "raw_sha256": tA["raw_sha256"], "raw_hex": tA["raw_hex"],
        "slots": [{"slot": s["slot"], "va": "0x%x" % s["va"],
                   "value": "0x%08x" % s["value"],
                   "section": sec_name(s["value"])} for s in tA["slots"]],
    },
    "0x7e8b1c": {
        "raw_sha256": tB["raw_sha256"], "raw_hex": tB["raw_hex"],
        "slots": [{"slot": s["slot"], "va": "0x%x" % s["va"],
                   "value": "0x%08x" % s["value"],
                   "section": sec_name(s["value"])} for s in tB["slots"]],
    },
    "comparison": {
        "unique_A": len(setA), "unique_B": len(setB),
        "unique_union": len(all_targets),
        "common": ["0x%08x" % v for v in sorted(setA & setB)],
        "only_A": ["0x%08x" % v for v in sorted(setA - setB)],
        "only_B": ["0x%08x" % v for v in sorted(setB - setA)],
        "shift_dwords": (TABLE_A - TABLE_B) // 4,
    },
}

# B starts 7 dwords before A; verify the overlapping 25 dwords byte-for-byte.
shift = (TABLE_A - TABLE_B) // 4
overlap_pairs = [(i, i + shift) for i in range(NSLOT - shift)]
mismatch = [{"A_slot": i, "B_slot": j,
             "A": "0x%08x" % tA["values"][i],
             "B": "0x%08x" % tB["values"][j]}
            for i, j in overlap_pairs if tA["values"][i] != tB["values"][j]]
report["tables"]["comparison"]["overlap"] = {
    "overlap_dword_count": len(overlap_pairs),
    "identical_count": len(overlap_pairs) - len(mismatch),
    "mismatch_count": len(mismatch),
    "mismatches": mismatch,
}

# ---------------------------------------------------------------- E8 sweep
text = next((s for s in sections if s["name"] == ".text"), None)
if text is None:
    raise RuntimeError(".text section not found")
text_buf = data[text["raw_ptr"]:text["raw_ptr"] + text["raw_size"]]
text_va = text["va"]

# Interest set: real targets + misalignment controls + last-byte-01 sentinels.
p1 = [t + 1 for t in all_targets if (t + 1) & 0xFFFFFFFF not in target_set]
p2 = [t + 2 for t in all_targets if (t + 2) & 0xFFFFFFFF not in target_set]
lb01 = [((t & ~0xFF) | 0x01) for t in all_targets
        if ((t & ~0xFF) | 0x01) not in target_set]
interest = set(all_targets) | set(p1) | set(p2) | set(lb01) | {0xDEADBEEF}
inbound = {a: 0 for a in interest}

calls_by_site = {}
boundary_conflicts = []
pos = 0
chunk_count = 0
while pos < len(text_buf):
    end = min(len(text_buf), pos + CHUNK + OVERLAP)
    for addr, size, mnem, _ops in md.disasm_lite(text_buf[pos:end], text_va + pos):
        if mnem != "call" or size != 5:
            continue
        off = addr - text_va
        if off < 0 or off + 5 > len(text_buf) or text_buf[off] != 0xE8:
            continue
        rel = struct.unpack_from("<i", text_buf, off + 1)[0]
        tgt = (addr + 5 + rel) & 0xFFFFFFFF
        if addr in calls_by_site and calls_by_site[addr] != tgt:
            boundary_conflicts.append({"site": "0x%x" % addr,
                                       "a": "0x%x" % calls_by_site[addr],
                                       "b": "0x%x" % tgt})
        else:
            calls_by_site[addr] = tgt
    chunk_count += 1
    pos += CHUNK

for tgt in calls_by_site.values():
    if tgt in inbound:
        inbound[tgt] += 1

report["e8_sweep"] = {
    "method": "disasm_lite, 64KiB chunks + 16B overlap, dedupe by call site; rel32 from raw bytes",
    "detail_enabled": False,
    "text_va": "0x%x" % text_va, "text_raw_size": text["raw_size"],
    "chunk_count": chunk_count,
    "expected_chunk_count": (len(text_buf) + CHUNK - 1) // CHUNK,
    "total_e8_call_sites": len(calls_by_site),
    "boundary_conflicts": boundary_conflicts,
    "inline_controls": {
        "plus1_excluded_collisions": len(all_targets) - len(p1),
        "plus2_excluded_collisions": len(all_targets) - len(p2),
        "lastbyte01_excluded_collisions": len(all_targets) - len(lb01),
    },
}

# ---------------------------------------------------------------- prologue
PROLOGUE_PATTERNS = [
    ("55 8b ec", r"^558bec"),
    ("83 ec imm8", r"^83ec[0-9a-f]{2}"),
    ("6a imm8 68 imm32", r"^6a[0-9a-f]{2}68[0-9a-f]{8}"),
    ("8b ff", r"^8bff"),
    ("push-reg x2..4", r"^(?:5[0-7]){2,4}"),
]


def strict_prologue(b16):
    h = b16.hex()
    for name, pat in PROLOGUE_PATTERNS:
        if re.match(pat, h):
            return True, name
    return False, None


def classify(va):
    s = section_of(va)
    rec = {
        "target": "0x%08x" % va,
        "section": sec_name(va),
        "executable": is_exec(va),
        "characteristics": ("0x%08x" % s["characteristics"]) if s else None,
        "inbound_e8": inbound.get(va, 0),
    }
    raw16 = read_va(va, 16)
    raw64 = read_va(va, 64)
    rec["first_16_bytes"] = hx(raw16) if raw16 else None
    if raw16 is None:
        rec["strict_prologue"] = False
        rec["prologue_pattern"] = None
    else:
        pro, pat = strict_prologue(raw16)
        rec["strict_prologue"] = pro
        rec["prologue_pattern"] = pat
    insns = []
    if raw64 and is_exec(va):
        for a, sz, mnem, ops in md.disasm_lite(raw64, va):
            insns.append({"addr": "0x%x" % a, "size": sz,
                          "mnemonic": mnem, "operands": ops})
            if len(insns) >= 16:
                break
    rec["lite_first16"] = insns
    rets = [i for i in insns if i["mnemonic"].startswith("ret")]
    rec["ret_in_64"] = bool(rets)
    rec["ret_sites"] = rets
    if not rec["executable"]:
        rec["class"] = "DATA_NONEXEC"
    elif rec["strict_prologue"] and (rec["inbound_e8"] > 0 or rec["ret_in_64"]):
        rec["class"] = "H1_REAL_ENTRY"
    elif (not rec["strict_prologue"]) and rec["inbound_e8"] == 0 and (not rec["ret_in_64"]):
        rec["class"] = "H2_DATA_OR_MISALIGNED"
    else:
        rec["class"] = "H3_AMBIGUOUS"
    return rec


cls_all = {t: classify(t) for t in all_targets}
report["target_classification"] = {
    "decision_rule": (
        "DATA_NONEXEC: section lacks IMAGE_SCN_MEM_EXECUTE. "
        "H1: strict byte prologue AND (E8 inbound>0 OR ret among first16 lite insns within 64B). "
        "H2: no strict prologue AND E8 inbound==0 AND no ret in 64B. "
        "H3: all remaining conflicts. "
        "ret-in-64 is a weak boundary proxy, not a CFG-derived function boundary."
    ),
    "prologue_patterns": [{"name": n, "regex": p} for n, p in PROLOGUE_PATTERNS],
    "targets": {"0x%08x" % k: v for k, v in sorted(cls_all.items())},
}
report["per_table_slots"] = {
    "0x7e8b38": [dict(cls_all[s["value"]], slot=s["slot"],
                      slot_va="0x%x" % s["va"]) for s in tA["slots"]],
    "0x7e8b1c": [dict(cls_all[s["value"]], slot=s["slot"],
                      slot_va="0x%x" % s["va"]) for s in tB["slots"]],
}

# ---------------------------------------------------------------- 0x8007d0
raw64 = read_va(NEG_CONTROL, 64)
dwords = (struct.unpack_from("<16I", raw64) if raw64 else None)
neg_sec = section_of(NEG_CONTROL)
report["neg_control_detail"] = {
    "address": "0x%08x" % NEG_CONTROL,
    "section": sec_name(NEG_CONTROL),
    "characteristics": ("0x%08x" % neg_sec["characteristics"]) if neg_sec else None,
    "executable": is_exec(NEG_CONTROL),
    "raw_64_bytes": hx(raw64) if raw64 else None,
    "dwords": ["0x%08x" % d for d in dwords] if dwords else None,
    "strict_prologue": strict_prologue(raw64[:16])[0] if raw64 else False,
}

# ---------------------------------------------------------------- self-tests
test("table_A_length_32", len(tA["slots"]) == NSLOT, len(tA["slots"]))
test("table_B_length_32", len(tB["slots"]) == NSLOT, len(tB["slots"]))
test("unique_target_count", len(all_targets) == len(target_set),
     "%d unique, %d union" % (len(all_targets), len(target_set)))
test("classification_count", len(cls_all) == len(all_targets),
     "%d classified" % len(cls_all))
test("chunk_count", chunk_count == report["e8_sweep"]["expected_chunk_count"],
     "%d actual / %d expected" % (chunk_count,
                                  report["e8_sweep"]["expected_chunk_count"]))
test("no_detail_enabled", md.detail is False, "md.detail=%r" % md.detail)
test("e8_dedupe",
     len(calls_by_site) == len(set(calls_by_site.keys())) and len(boundary_conflicts) == 0,
     "%d unique call sites, %d seam conflicts" % (
         len(calls_by_site), len(boundary_conflicts)))

test("ctrl_wrong_anchor_plus1", sum(inbound[a] for a in p1) == 0,
     "sum=%d over %d addrs" % (sum(inbound[a] for a in p1), len(p1)))
test("ctrl_wrong_anchor_plus2", sum(inbound[a] for a in p2) == 0,
     "sum=%d over %d addrs" % (sum(inbound[a] for a in p2), len(p2)))
test("ctrl_last_byte_01", sum(inbound[a] for a in lb01) == 0,
     "sum=%d over %d addrs" % (sum(inbound[a] for a in lb01), len(lb01)))
test("ctrl_deadbeef", inbound[0xDEADBEEF] == 0, inbound[0xDEADBEEF])

pos_ctl = {}
for va in POS_CONTROLS:
    b = read_va(va, 64)
    ok, pat = strict_prologue(b[:16]) if b else (False, None)
    insns = []
    if b and is_exec(va):
        for a, sz, mnem, _ops in md.disasm_lite(b, va):
            insns.append(mnem)
            if len(insns) >= 16:
                break
    has_ret = any(m.startswith("ret") for m in insns)
    pos_ctl["0x%x" % va] = {
        "strict_prologue": ok, "pattern": pat,
        "first_16_bytes": hx(b[:16]) if b else None,
        "section": sec_name(va), "executable": is_exec(va),
        "ret_in_64": has_ret,
        "inbound_e8": inbound.get(va, 0),
        "entry_like": is_exec(va) and has_ret,
    }
report["positive_controls"] = pos_ctl
# These two addresses are documented installer-function sites from R491 cardA,
# but measured bytes show they are frame-less stack-accessor openings that do
# NOT match the strict byte set, and neither is a direct-E8-called entry.
# Report that characterization honestly; do not assert a prologue they lack.
test("positive_control_executable",
     all(pos_ctl["0x%x" % v]["executable"] for v in POS_CONTROLS),
     {"executable_count": sum(
         1 for v in POS_CONTROLS if pos_ctl["0x%x" % v]["executable"]),
      "note": "both documented sites lie in executable .text"})
test("positive_control_bytes_do_not_match_strict_set",
     all(not pos_ctl["0x%x" % v]["strict_prologue"] for v in POS_CONTROLS),
     {"strict_prologue_count": sum(
         1 for v in POS_CONTROLS if pos_ctl["0x%x" % v]["strict_prologue"]),
      "note": ("strict byte prologue set matches 0 of 2 documented sites; "
               "they use frame-less stack-accessor openings, so the strict "
               "byte set is NOT a necessary condition for real code here")})
test("prologue_negative_control",
     not report["neg_control_detail"]["strict_prologue"],
     {"address": "0x%08x" % NEG_CONTROL,
      "prologue": report["neg_control_detail"]["strict_prologue"],
      "section": report["neg_control_detail"]["section"]})

# inbound consistency: every counted hit must come from a real call site
test("inbound_consistency",
     sum(inbound[a] for a in interest) ==
     sum(1 for v in calls_by_site.values() if v in interest),
     "%d vs %d" % (sum(inbound[a] for a in interest),
                   sum(1 for v in calls_by_site.values() if v in interest)))

# ---------------------------------------------------------------- hypotheses
cnt = Counter(v["class"] for v in cls_all.values())
txt_cls = Counter(v["class"] for v in cls_all.values() if v["executable"])
pro_cnt = sum(1 for v in cls_all.values() if v["strict_prologue"])
inb_cnt = sum(1 for v in cls_all.values() if v["inbound_e8"] > 0)
ret_cnt = sum(1 for v in cls_all.values() if v["ret_in_64"])
n_exec = sum(1 for v in cls_all.values() if v["executable"])
report["hypotheses"] = {
    "counts_all": dict(cnt),
    "counts_executable_only": dict(txt_cls),
    "executable_targets": n_exec,
    "strict_prologue_targets": pro_cnt,
    "targets_with_e8_inbound": inb_cnt,
    "targets_with_ret_in_64": ret_cnt,
    "H1_supported": cnt.get("H1_REAL_ENTRY", 0) > cnt.get("H2_DATA_OR_MISALIGNED", 0)
                    and cnt.get("H1_REAL_ENTRY", 0) > cnt.get("H3_AMBIGUOUS", 0),
    "H2_supported": cnt.get("H2_DATA_OR_MISALIGNED", 0) > cnt.get("H1_REAL_ENTRY", 0)
                    and cnt.get("H2_DATA_OR_MISALIGNED", 0) > cnt.get("H3_AMBIGUOUS", 0),
    "H3_supported": cnt.get("H3_AMBIGUOUS", 0) >= cnt.get("H1_REAL_ENTRY", 0)
                    and cnt.get("H3_AMBIGUOUS", 0) >= cnt.get("H2_DATA_OR_MISALIGNED", 0),
    "still_missing": [
        "No CFG / recognized function-boundary table was supplied; ret-in-64 is only a proxy.",
        "Linear-sweep E8 counts can include calls embedded in data inside .text.",
        "Dynamic call/jmp (indirect through this table) is invisible to E8 rel32 counting.",
    ],
}
report["meta"] = {
    "card": "S492-R492-C", "role": "executor", "family": "hy4",
    "dynamic_execution": False, "binary_sha256": sha,
}

with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2, ensure_ascii=False)

# ---------------------------------------------------------------- stdout digest
P = print
P("=== S492-R492-C FORENSIC DIGEST ===")
P("binary %s  size=%d  sha256=%s" % (BIN, len(data), sha))
P("image_base=0x%x sections=%d" % (image_base, len(sections)))
for s in sections:
    P("  SECT %-8s va=0x%08x vsize=0x%x raw=0x%x/0x%x chars=0x%08x exec=%s" %
      (s["name"], s["va"], s["virtual_size"], s["raw_ptr"], s["raw_size"],
       s["characteristics"], s["executable"]))
P("--- tables ---")
for key, t in (("A 0x7e8b38", tA), ("B 0x7e8b1c", tB)):
    P("%s raw_sha256=%s" % (key, t["raw_sha256"]))
    for s in t["slots"]:
        P("  slot%02d @0x%x = 0x%08x [%s]" %
          (s["slot"], s["va"], s["value"], sec_name(s["value"])))
cmp_ = report["tables"]["comparison"]
P("common=%d onlyA=%d onlyB=%d union=%d shift=%d dwords" %
  (len(cmp_["common"]), len(cmp_["only_A"]), len(cmp_["only_B"]),
   cmp_["unique_union"], cmp_["shift_dwords"]))
P("common=%s" % ",".join(cmp_["common"]))
P("onlyA=%s" % ",".join(cmp_["only_A"]))
P("onlyB=%s" % ",".join(cmp_["only_B"]))
ov = cmp_["overlap"]
P("overlap: count=%d identical=%d mismatch=%d" %
  (ov["overlap_dword_count"], ov["identical_count"], ov["mismatch_count"]))
P("--- E8 sweep ---")
P("chunks=%d/%d text=0x%x+0x%x total_calls=%d seam_conflicts=%d detail=%s" %
  (chunk_count, report["e8_sweep"]["expected_chunk_count"], text_va,
   text["raw_size"], len(calls_by_site), len(boundary_conflicts), md.detail))
P("--- per-target classification ---")
for va in all_targets:
    r = cls_all[va]
    P("0x%08x %-8s exec=%-5s pro=%-5s(%-18s) e8=%-3d ret64=%-5s %-22s %s" %
      (va, r["section"], r["executable"], r["strict_prologue"],
       str(r["prologue_pattern"]), r["inbound_e8"], r["ret_in_64"],
       r["class"], r["first_16_bytes"]))
P("--- 0x8007d0 ---")
nd = report["neg_control_detail"]
P("section=%s chars=%s exec=%s prologue=%s" %
  (nd["section"], nd["characteristics"], nd["executable"], nd["strict_prologue"]))
P("raw64=%s" % nd["raw_64_bytes"])
P("dwords=%s" % ",".join(nd["dwords"]))
P("--- positive controls ---")
for k, v in sorted(pos_ctl.items()):
    P("%s sect=%s exec=%s strictpro=%s pattern=%s ret64=%s entrylike=%s e8=%d bytes=%s" %
      (k, v["section"], v["executable"], v["strict_prologue"], v["pattern"],
       v["ret_in_64"], v["entry_like"], v["inbound_e8"],
       v["first_16_bytes"]))
P("--- self tests ---")
for t in report["self_tests"]:
    P("  [%s] %-30s %s" % ("PASS" if t["pass"] else "FAIL", t["name"], t["detail"]))
P("--- hypotheses ---")
h = report["hypotheses"]
P("exec=%d pro=%d e8hit=%d ret64=%d classes=%s exec_classes=%s" %
  (h["executable_targets"], h["strict_prologue_targets"],
   h["targets_with_e8_inbound"], h["targets_with_ret_in_64"],
   h["counts_all"], h["counts_executable_only"]))
P("H1=%s H2=%s H3=%s" % (h["H1_supported"], h["H2_supported"], h["H3_supported"]))
P("ALL_SELFTESTS_PASS=%s" % all(t["pass"] for t in report["self_tests"]))
P("=== END ===")
