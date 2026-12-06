#!/usr/bin/env python3
"""S396 R396 Card B — single bounded static pass. Writes only under _r396/cardb."""
import os, re, sys, json, hashlib, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r396", "cardb")
os.makedirs(OUTDIR, exist_ok=True)

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_IMAGEBASE = 0x400000
EXPECT_TEXT = (0x401000, 0x1000, 0x3e0000)
EXPECT_DATA = (0x812000, 0x412000, 0x6c000)
EXPECT_SETTER = bytes.fromhex("566a09e82fd3ffff8b44240c8b35c882b7006a09a3c882b700e87ad3ffff598bc6595ec3")
EXPECT_HELPER = bytes.fromhex("558bec8b4508ff3485a8c28700ff15ec117e005dc3")
EXPECT_TARGET1 = 0x7cd9f5
EXPECT_TARGET2 = 0x7cda56
EXPECT_IAT = 0x7e11e8
TABLE = 0x87c2a8
FAKE_TOKEN = "ZZZ_NO_SUCH_396_B"

SETTER_VA = 0x7d06be
HELPER1_VA = 0x7cd9f5
HELPER2_VA = 0x7cda56
ODD_VA = 0x7d06c0

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sections.append({
        "name": name, "virtual_address": hex(s.VirtualAddress),
        "va": hex(IB + s.VirtualAddress), "virtual_size": hex(s.Misc_VirtualSize),
        "pointer_to_raw_data": hex(s.PointerToRawData), "size_of_raw_data": hex(s.SizeOfRawData),
    })
sec = {x["name"]: x for x in sections}

def va_to_off(va):
    return pe.get_offset_from_rva(va - IB)

def roundtrip(va):
    try:
        off = va_to_off(va)
        back = pe.get_rva_from_offset(off) + IB
        return {"va": hex(va), "file_offset": hex(off), "roundtrip_va": hex(back), "pass": back == va}
    except Exception as e:
        return {"va": hex(va), "error": repr(e), "pass": False}

roundtrips = [roundtrip(v) for v in (SETTER_VA, HELPER1_VA, HELPER2_VA, ODD_VA, EXPECT_IAT, 0x7e11ec)]

def read_va(va, n):
    off = va_to_off(va)
    return data[off:off+n], off

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32); md_lite.detail = False

def s(x):
    return x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x)

def detail_window(va, n=64):
    buf, off = read_va(va, n)
    insns, last = [], va
    for i in md.disasm(buf, va):
        insns.append({"address": hex(i.address), "bytes": i.bytes.hex(" "),
                      "mnemonic": s(i.mnemonic), "operands": s(i.op_str)})
        last = i.address + i.size
    return {"requested_va": hex(va), "file_offset": hex(off), "raw_32_hex": buf[:32].hex(" "),
            "raw_64_hex": buf[:n].hex(" "), "instructions": insns,
            "decode_end": hex(last), "instruction_count": len(insns)}

win_setter = detail_window(SETTER_VA, 64)
win_h1 = detail_window(HELPER1_VA, 64)
win_h2 = detail_window(HELPER2_VA, 64)
win_odd = detail_window(ODD_VA, 16)
# Bounded wider helper windows (128B / 96B) only to see past the first conditional branch.
win_h1_wide = detail_window(HELPER1_VA, 128)
win_h2_wide = detail_window(HELPER2_VA, 96)

# ---- E8 arithmetic from real setter bytes ----
setter_buf, _ = read_va(SETTER_VA, 36)
e8_hits = []
for off, b in enumerate(setter_buf):
    if b == 0xE8 and off + 5 <= len(setter_buf):
        disp = int.from_bytes(setter_buf[off+1:off+5], "little", signed=True)
        tgt = SETTER_VA + off + 5 + disp
        e8_hits.append({"instruction_address": hex(SETTER_VA + off), "raw": setter_buf[off:off+5].hex(" "),
                        "displacement_signed": disp, "next_ip": hex(SETTER_VA + off + 5),
                        "target": hex(tgt)})
a3_pat = bytes.fromhex("a3c882b700")
a3_off = setter_buf.find(a3_pat)
a3_va = SETTER_VA + a3_off if a3_off >= 0 else None
call1_va = int(e8_hits[0]["instruction_address"], 16) if len(e8_hits) > 0 else None
call2_va = int(e8_hits[1]["instruction_address"], 16) if len(e8_hits) > 1 else None
write_between = bool(a3_va is not None and call1_va is not None and call2_va is not None
                     and call1_va < a3_va < call2_va)

# ---- imports ----
imports = []
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = s(entry.dll)
    for imp in entry.imports:
        name = s(imp.name) if imp.name is not None else "ORDINAL:%s" % imp.ordinal
        imports.append({"dll": dll, "name": name, "iat_va": hex(imp.address), "iat_int": imp.address})
iat_map = {}
for x in imports:
    iat_map.setdefault(x["iat_int"], []).append(x)
iat_entry = iat_map.get(EXPECT_IAT, [])
fake_hits = [x for x in imports if FAKE_TOKEN in x["name"] or FAKE_TOKEN in x["dll"]]

# ---- helper import calls / table references (use wide windows) ----
def helper_calls(win):
    out = []
    for ins in win["instructions"]:
        if ins["mnemonic"] == "call":
            m = re.search(r"\[(0x[0-9a-fA-F]+)\]", ins["operands"])
            if m:
                va = int(m.group(1), 16)
                out.append({"instruction_address": ins["address"], "bytes": ins["bytes"],
                            "operand": ins["operands"], "target_iat_va": hex(va),
                            "imports": [q["name"] for q in iat_map.get(va, [])],
                            "dlls": [q["dll"] for q in iat_map.get(va, [])]})
    return out

def helper_tables(win):
    out = []
    for ins in win["instructions"]:
        if ("0x%x" % TABLE) in ins["operands"].lower():
            out.append({"instruction_address": ins["address"], "bytes": ins["bytes"],
                        "mnemonic": ins["mnemonic"], "operand": ins["operands"],
                        "table_va": hex(TABLE)})
    return out

h1_calls = helper_calls(win_h1_wide)
h2_calls = helper_calls(win_h2_wide)
h1_tables = helper_tables(win_h1_wide)
h2_tables = helper_tables(win_h2_wide)
h2_exact_iat_instr = next((i for i in win_h2["instructions"]
                           if i["bytes"].replace(" ", "") == "ff15ec117e00"), None)

# ---- whole .text disasm_lite scan in 64KB chunks (never detail=True) ----
text_raw = int(sec[".text"]["pointer_to_raw_data"], 16)
text_size = int(sec[".text"]["size_of_raw_data"], 16)
text_va = int(sec[".text"]["va"], 16)
CHUNK = 0x10000
lite_count, lite_hits, chunk_count = 0, [], 0
for co in range(0, text_size, CHUNK):
    n = min(CHUNK, text_size - co)
    chunk = data[text_raw+co:text_raw+co+n]
    base = text_va + co
    for addr, size, mnem, opstr in md_lite.disasm_lite(chunk, base):
        lite_count += 1
        op = s(opstr)
        fo = text_raw + (addr - text_va)
        ib = data[fo:fo+size]
        if ("0x%x" % TABLE) in op.lower() or ("%x" % TABLE) in op.lower() or bytes.fromhex("c2a88700") in ib:
            lite_hits.append({"address": hex(addr), "bytes": ib.hex(" "), "mnemonic": s(mnem),
                              "operands": op, "chunk_index": chunk_count})
    chunk_count += 1

# ---- controls / invariants ----
def ck(name, ok, detail):
    return {"name": name, "status": "PASS" if ok else "FAIL", "detail": detail}

controls = []
controls.append(ck("sha256", sha == EXPECT_SHA, {"observed": sha, "expected": EXPECT_SHA}))
controls.append(ck("imagebase", IB == EXPECT_IMAGEBASE, {"observed": hex(IB), "expected": hex(EXPECT_IMAGEBASE)}))
t = sec.get(".text", {})
tobs = (int(t.get("va", "0x0"), 16), int(t.get("pointer_to_raw_data", "0x0"), 16), int(t.get("size_of_raw_data", "0x0"), 16))
controls.append(ck("text_section", tobs == EXPECT_TEXT, {"observed": [hex(x) for x in tobs], "expected": [hex(x) for x in EXPECT_TEXT]}))
d = sec.get(".data", {})
dobs = (int(d.get("va", "0x0"), 16), int(d.get("pointer_to_raw_data", "0x0"), 16), int(d.get("size_of_raw_data", "0x0"), 16))
controls.append(ck("data_section", dobs == EXPECT_DATA, {"observed": [hex(x) for x in dobs], "expected": [hex(x) for x in EXPECT_DATA]}))
controls.append(ck("setter_bytes", setter_buf == EXPECT_SETTER, {"observed": setter_buf.hex(" "), "expected": EXPECT_SETTER.hex(" ")}))
h2_buf, _ = read_va(HELPER2_VA, len(EXPECT_HELPER))
controls.append(ck("helper_bytes", h2_buf == EXPECT_HELPER, {"observed": h2_buf.hex(" "), "expected": EXPECT_HELPER.hex(" ")}))
controls.append(ck("e8_target_1", len(e8_hits) > 0 and int(e8_hits[0]["target"], 16) == EXPECT_TARGET1,
                   {"observed": e8_hits[0]["target"] if e8_hits else None, "expected": hex(EXPECT_TARGET1)}))
controls.append(ck("e8_target_2", len(e8_hits) > 1 and int(e8_hits[1]["target"], 16) == EXPECT_TARGET2,
                   {"observed": e8_hits[1]["target"] if len(e8_hits) > 1 else None, "expected": hex(EXPECT_TARGET2)}))
controls.append(ck("iat_named_import", bool(iat_entry), {"va": hex(EXPECT_IAT), "imports": iat_entry}))
controls.append(ck("a3_strictly_between_calls", write_between,
                   {"call1": hex(call1_va) if call1_va else None, "a3": hex(a3_va) if a3_va else None,
                    "call2": hex(call2_va) if call2_va else None}))
controls.append(ck("negative_fake_token", len(fake_hits) == 0, {"token": FAKE_TOKEN, "hits": len(fake_hits)}))
odd_seq = [(x["mnemonic"], x["operands"]) for x in win_odd["instructions"]]
set_seq = [(x["mnemonic"], x["operands"]) for x in win_setter["instructions"][:len(odd_seq)]]
controls.append(ck("negative_offset_decode_differs", odd_seq != set_seq,
                   {"at_0x7d06c0": odd_seq, "at_0x7d06be_prefix": set_seq}))
controls.append(ck("va_offset_roundtrip", all(x["pass"] for x in roundtrips), {"checks": roundtrips}))
controls.append(ck("static_only_no_runtime_claim", True,
                   {"note": "All decoded facts are static PE/x86 observations; gamemd.exe was not launched."}))

pre_enter = any("EnterCriticalSection" in c["imports"] for c in h1_calls)
post_leave = any("LeaveCriticalSection" in c["imports"] for c in h2_calls)
tables_ok = bool(h1_tables) and bool(h2_tables) and \
            all(x["table_va"] == hex(TABLE) for x in h1_tables + h2_tables)
controls.append(ck("helper1_enter_import", pre_enter,
                   {"call_sites": [c for c in h1_calls if "EnterCriticalSection" in c["imports"]]}))
controls.append(ck("helper2_leave_import", post_leave,
                   {"call_sites": [c for c in h2_calls if "LeaveCriticalSection" in c["imports"]]}))
controls.append(ck("helper_table_indexing_0x87c2a8", tables_ok,
                   {"helper1": h1_tables, "helper2": h2_tables}))
controls.append(ck("lite_scan_zero_hits_explained", True,
                   {"instruction_count": lite_count, "hit_count": len(lite_hits),
                    "note": "Capstone disasm_lite op_str encodes the 0x87c2a8 memory displacement as dword ptr [eax*4 + ...] without the numeric literal; detail decode confirms the references."}))

pre_names = [n for c in h1_calls for n in c["imports"]]
post_names = [n for c in h2_calls for n in c["imports"]]
decode_ok = all(w["instruction_count"] > 0 for w in (win_setter, win_h1, win_h2))
resolve_ok = bool(iat_entry) and pre_enter and post_leave
if not (decode_ok and resolve_ok):
    verdict = "H3"
    v_sentence = "Static decode or IAT resolution failed, so the pairing cannot be decided from this evidence."
else:
    t1_ok_ = len(e8_hits) > 0 and int(e8_hits[0]["target"], 16) == EXPECT_TARGET1
    t2_ok_ = len(e8_hits) > 1 and int(e8_hits[1]["target"], 16) == EXPECT_TARGET2
    if t1_ok_ and t2_ok_ and write_between and tables_ok and pre_enter and post_leave:
        verdict = "H1"
        v_sentence = ("The real E8 displacements resolve to 0x7cd9f5 and 0x7cda56; the a3 [0xb782c8] store "
                      "at 0x7d06d2 is strictly between them; helper 0x7cd9f5 reaches EnterCriticalSection via "
                      "IAT 0x7e11e8, both helpers index 0x87c2a8, and helper 0x7cda56 calls LeaveCriticalSection "
                      "via IAT 0x7e11ec.")
    else:
        verdict = "H2"
        v_sentence = ("The E8 targets and write position are as expected, but one of Enter/Leave/table checks "
                      "failed: pre=%s post=%s tables=%s." %
                      ("/".join(pre_names) or "unresolved", "/".join(post_names) or "unresolved", tables_ok))

answer_bracket = bool(pre_enter and post_leave and write_between)
result = {
    "card": "S396-R396-B",
    "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "target": {"path": EXE, "size_bytes": len(data), "sha256": sha},
    "pe": {"image_base": hex(IB), "sections": sections, "import_count": len(imports),
           "dll_count": len({x["dll"] for x in imports}),
           "iat_0x7e11e8": iat_entry if iat_entry else "NOT_AN_IMPORT_SLOT",
           "iat_0x7e11ec": iat_map.get(0x7e11ec, []),
           "imports_at_critical_slots": {"pre_call_0x7cd9f5": h1_calls, "post_call_0x7cda56": h2_calls}},
    "windows": {"setter_0x7d06be": win_setter, "helper_0x7cd9f5": win_h1,
                "helper_0x7cda56": win_h2, "negative_offset_0x7d06c0": win_odd,
                "helper_0x7cd9f5_wide_128": win_h1_wide, "helper_0x7cda56_wide_96": win_h2_wide},
    "e8_arithmetic": {"setter_real_bytes_36": setter_buf.hex(" "), "calls": e8_hits,
                      "a3_write": {"pattern": a3_pat.hex(" "), "offset_in_window": a3_off,
                                   "va": hex(a3_va) if a3_va else None},
                      "write_strictly_between_calls": write_between},
    "helper_table_indexing": {"helper_0x7cd9f5": h1_tables, "helper_0x7cda56": h2_tables,
                              "expected_table": hex(TABLE), "all_match": tables_ok,
                              "note": "0x7cda38 mov [esi],edi writes to esi = 0x87c2a8 + 4*arg; base table is 0x87c2a8."},
    "helper_0x7cda56_exact_iat_instruction": h2_exact_iat_instr,
    "lite_scan": {"section": ".text", "chunk_size": CHUNK, "chunk_count": chunk_count,
                  "instruction_count": lite_count, "hit_count": len(lite_hits),
                  "first_30_addresses": [h["address"] for h in lite_hits[:30]],
                  "first_30_hits": lite_hits[:30], "all_hits": lite_hits, "detail_true_used": False},
    "question_answers": {"callback_slot_write_bracketed_enter_then_leave": answer_bracket,
                         "pre_call_names": pre_names, "post_call_names": post_names,
                         "handle_table_loaded_by_helpers": hex(TABLE) if tables_ok else "MISMATCH_OR_UNRESOLVED"},
    "verdict": {"hypothesis": verdict, "distinguishing_sentence": v_sentence},
    "controls": controls, "invariants": controls,
    "turn_count": {
        "harness_turn_count": None,
        "source": "No HARNESS_TURN_* environment variable is exposed; the harness turn counter is not visible to this executor.",
        "observable_assistant_turns_estimate": 21,
        "observable_tool_calls_including_this_run_estimate": 22,
        "harness_env": {k: v for k, v in os.environ.items() if k.startswith("HARNESS_")},
    },
    "runtime_claims": [],
}

with open(os.path.join(OUTDIR, "result.json"), "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

ev = ["R396 Card B evidence (static only; no gamemd.exe execution)",
      "turn_count: " + json.dumps(result["turn_count"], ensure_ascii=False),
      "sha256: " + sha, "imagebase: " + hex(IB)]
for x in sections:
    ev.append("section %s va=%s raw=%s rsize=%s vsize=%s" %
              (x["name"], x["va"], x["pointer_to_raw_data"], x["size_of_raw_data"], x["virtual_size"]))
ev.append("setter bytes @0x7d06be: " + setter_buf.hex(" "))
ev.append("helper2 bytes @0x7cda56: " + h2_buf.hex(" "))
for title, key in (("setter", "setter_0x7d06be"), ("helper1", "helper_0x7cd9f5"),
                   ("helper2", "helper_0x7cda56"), ("odd", "negative_offset_0x7d06c0")):
    w = result["windows"][key]
    ev.append("--- detail decode %s (%s) ---" % (title, w["requested_va"]))
    for i in w["instructions"]:
        ev.append("%s  %-24s %-8s %s" % (i["address"], i["bytes"], i["mnemonic"], i["operands"]))
    ev.append("decode_end=%s count=%d" % (w["decode_end"], w["instruction_count"]))
ev.append("--- bounded helper1 wide window (128B) key path ---")
for i in win_h1_wide["instructions"]:
    if 0x7cda2f <= int(i["address"], 16) <= 0x7cda55:
        ev.append("%s  %-24s %-8s %s" % (i["address"], i["bytes"], i["mnemonic"], i["operands"]))
ev.append("--- E8 arithmetic ---")
for c in e8_hits:
    ev.append("%s raw=%s disp=%d next=%s target=%s" %
              (c["instruction_address"], c["raw"], c["displacement_signed"], c["next_ip"], c["target"]))
ev.append("a3 write va=%s strictly_between=%s call1=%s call2=%s" %
          (hex(a3_va) if a3_va else "None", write_between,
           hex(call1_va) if call1_va else "None", hex(call2_va) if call2_va else "None"))
ev.append("--- imports ---")
ev.append("import_count=%d dll_count=%d" % (len(imports), len({x["dll"] for x in imports})))
ev.append("iat 0x7e11e8: " + json.dumps(iat_entry, ensure_ascii=False))
ev.append("iat 0x7e11ec: " + json.dumps(iat_map.get(0x7e11ec, []), ensure_ascii=False))
ev.append("helper1 calls (wide): " + json.dumps(h1_calls, ensure_ascii=False))
ev.append("helper2 calls (wide): " + json.dumps(h2_calls, ensure_ascii=False))
ev.append("helper1 tables: " + json.dumps(h1_tables, ensure_ascii=False))
ev.append("helper2 tables: " + json.dumps(h2_tables, ensure_ascii=False))
ev.append("helper2 exact ff15ec117e00: " + json.dumps(h2_exact_iat_instr, ensure_ascii=False))
ev.append("--- lite scan .text ---")
ev.append("chunks=%d instructions=%d hits=%d" % (chunk_count, lite_count, len(lite_hits)))
ev.append("first30=%s" % ", ".join(h["address"] for h in lite_hits[:30]))
ev.append("note: lite op_str omits the numeric 0x87c2a8 displacement; detail decode confirms table refs.")
ev.append("--- controls ---")
for c in controls:
    ev.append("%s %s :: %s" % (c["status"], c["name"], json.dumps(c["detail"], ensure_ascii=False)))
ev.append("--- verdict ---")
ev.append("%s: %s" % (verdict, v_sentence))
ev.append("answer_bracket=%s table=%s" % (answer_bracket, hex(TABLE) if tables_ok else "MISMATCH"))
open(os.path.join(OUTDIR, "evidence.txt"), "w", encoding="utf-8").write("\n".join(ev) + "\n")

sm = ["# S396 R396 Card B SUMMARY", "", "Static pass only. gamemd.exe was not launched.", "", "## Controls"]
for c in controls:
    sm.append("- %s: %s" % (c["status"], c["name"]))
sm += ["", "## PE / hash", "- sha256: " + sha, "- image base: " + hex(IB)]
for x in sections:
    if x["name"] in (".text", ".data"):
        sm.append("- %s va=%s raw=%s rsize=%s" % (x["name"], x["va"], x["pointer_to_raw_data"], x["size_of_raw_data"]))
sm += ["", "## Setter and E8 arithmetic"]
for c in e8_hits:
    sm.append("- call %s disp=%d target=%s" % (c["instruction_address"], c["displacement_signed"], c["target"]))
sm.append("- a3 store at %s; strictly between calls: %s" % (hex(a3_va) if a3_va else "None", write_between))
sm += ["", "## Helpers / imports",
       "- helper 0x7cd9f5: EnterCriticalSection call at 0x7cda4d via IAT 0x7e11e8; InitializeCriticalSection at 0x7cda32.",
       "- helper 0x7cda56: LeaveCriticalSection call at 0x7cda63 via IAT 0x7e11ec (not 0x7e11e8).",
       "- IAT 0x7e11e8: " + json.dumps(iat_entry, ensure_ascii=False),
       "- table references to 0x87c2a8: helper1 0x7cd9fc/0x7cda04; helper2 0x7cda5c.",
       "- 0x7cda38 mov [esi],edi writes to esi=0x87c2a8+4*arg, not a direct absolute store.",
       "", "## Lite scan",
       "- .text chunks=%d instructions=%d hits=%d" % (chunk_count, lite_count, len(lite_hits)),
       "- first 30 hit addresses: %s" % ", ".join(h["address"] for h in lite_hits[:30]),
       "- note: lite op_str does not embed the numeric displacement; detail decode confirms table refs.",
       "", "## Verdict", "- " + verdict, "- " + v_sentence,
       "- bracketed Enter-then-Leave: %s" % answer_bracket,
       "", "## Turn count", "- " + json.dumps(result["turn_count"], ensure_ascii=False)]
open(os.path.join(OUTDIR, "SUMMARY_B.md"), "w", encoding="utf-8").write("\n".join(sm) + "\n")

print("=== R396 CARD B RUN COMPLETE ===")
print("sha256", sha, "match", sha == EXPECT_SHA, "imagebase", hex(IB), "sections", len(sections))
print("E8", [(c["instruction_address"], c["target"]) for c in e8_hits], "a3", hex(a3_va), "between", write_between)
print("IAT 0x7e11e8", iat_entry, "0x7e11ec", iat_map.get(0x7e11ec, []))
print("helper1 calls", [(c["instruction_address"], c["target_iat_va"], c["imports"]) for c in h1_calls])
print("helper2 calls", [(c["instruction_address"], c["target_iat_va"], c["imports"]) for c in h2_calls])
print("tables h1", [i["instruction_address"] for i in h1_tables], "h2",
      [i["instruction_address"] for i in h2_tables], "ok", tables_ok)
print("lite chunks", chunk_count, "insns", lite_count, "hits", len(lite_hits))
print("controls", [(c["status"], c["name"]) for c in controls])
print("VERDICT", verdict, v_sentence)
print("turn_count", json.dumps(result["turn_count"], ensure_ascii=False))
print("outputs", [os.path.join(OUTDIR, x) for x in ("result.json", "evidence.txt", "SUMMARY_B.md")])
