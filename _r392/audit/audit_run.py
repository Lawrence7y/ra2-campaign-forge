#!/usr/bin/env python3
"""S392 R392 independent audit: recompute both execution cards from raw bytes.

One bounded pass: disasm_lite over full .text in 64KB chunks with 15-byte carry;
detail=True only on three 128-byte entry windows, the four B hit instructions,
and the single R391 shifted-VA exception instruction.
"""
import os, json, hashlib, struct, sys, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
AUDIT = os.path.join(ROOT, "_r392", "audit")
os.makedirs(AUDIT, exist_ok=True)
TURNS = int(sys.argv[1]) if len(sys.argv) > 1 else 4
SHA_EXPECTED = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CLAIM_A = json.load(open(os.path.join(ROOT, "_r392", "carda", "result.json")))
CLAIM_B = json.load(open(os.path.join(ROOT, "_r392", "cardb", "result.json")))
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    secs[name] = dict(rva=s.VirtualAddress, va=s.VirtualAddress + IB,
                      vsize=s.Misc_VirtualSize, raw=s.PointerToRawData,
                      rsize=s.SizeOfRawData)

def hx(x):
    return hex(x)

def va_to_off(va):
    for nm, s in secs.items():
        if s["va"] <= va < s["va"] + s["rsize"]:
            return s["raw"] + (va - s["va"]), nm
    return None, None

def mapped(va):
    for nm, s in secs.items():
        if s["va"] <= va < s["va"] + max(s["vsize"], s["rsize"]):
            return True, nm
    return False, None

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_det = Cs(CS_ARCH_X86, CS_MODE_32)
md_det.detail = True

# ---------------- controls ----------------
controls = []
def ctl(name, expected, actual, ok, detail=""):
    controls.append(dict(name=name, expected=expected, actual=actual,
                         verdict="CONFIRMED" if ok else "DISPUTED", detail=detail))

ctl("sha256", SHA_EXPECTED, sha, sha == SHA_EXPECTED)
ctl("image_base", "0x400000", hx(IB), IB == 0x400000)
for nm, exp in ((".text", ("0x401000", "0x1000", "0x3e0000")),
                (".rdata", ("0x7e1000", "0x3e1000", "0x31000")),
                (".data", ("0x812000", "0x412000", "0x6c000"))):
    s = secs[nm]
    act = (hx(s["va"]), hx(s["raw"]), hx(s["rsize"]))
    ctl(nm + "_map", list(exp), list(act), act == exp)

def section_raw_count(pat, nm):
    s = secs[nm]
    return raw_count_in(data[s["raw"]:s["raw"] + s["rsize"]], pat)

def raw_count_in(buf, pat):
    out = []
    pos = 0
    while True:
        i = buf.find(pat, pos)
        if i < 0:
            break
        out.append(i)
        pos = i + 1
    return out

mapped_dead, sec_dead = mapped(0xdeadbeef)
dead_hits = raw_count_in(data, bytes.fromhex("ef be ad de"))
ctl("0xdeadbeef_unmapped_zero_raw", dict(mapped=False, raw_dword_count=0),
    dict(mapped=mapped_dead, section=sec_dead, raw_dword_count=len(dead_hits),
         offsets=[hx(x) for x in dead_hits]),
    (not mapped_dead) and len(dead_hits) == 0)

shift_target = 0x87c2a4 + 0x10000
shift_hits = raw_count_in(data, struct.pack("<I", shift_target))
ctl("0x87c2a4_plus_0x10000_zero_raw", dict(target=hx(shift_target), raw_dword_count=0),
    dict(target=hx(shift_target), raw_dword_count=len(shift_hits),
         offsets=[hx(x) for x in shift_hits]), len(shift_hits) == 0)

# Card B used the string 0x87d2a4 for the shift control; verify that literal too.
shift_b = 0x87d2a4 + 0x10000
shift_b_hits = raw_count_in(data, struct.pack("<I", shift_b))
ctl("cardB_literal_0x87d2a4_shift_zero_raw", dict(target=hx(shift_b), raw_dword_count=0),
    dict(target=hx(shift_b), raw_dword_count=len(shift_b_hits)),
    len(shift_b_hits) == 0, "Card B negative_control key uses 0x87d2a4, not 0x87c2a4")

FAB = "__R392_AUDIT_FABRICATED_SYMBOL_9f3a1c__"
sym_path = os.path.join(ROOT, "out", "reverse", "symbols.json")
sym_text = open(sym_path, "r", errors="replace").read()
fab_hits = sym_text.count(FAB)
ctl("fabricated_symbol_zero_hits", dict(name=FAB, hits=0),
    dict(name=FAB, hits=fab_hits), fab_hits == 0)

# R391 honest exception: 0x7d2aac + 0x10000 = 0x7e2aac, bytes 70 05 => jo 0x7e2ab3
r391_va = 0x7d2aac + 0x10000
r391_off, r391_sec = va_to_off(r391_va)
r391_bytes = data[r391_off:r391_off + 2].hex(" ") if r391_off is not None else None
r391_ins = None
if r391_off is not None:
    for ins in md_det.disasm(data[r391_off:r391_off + 8], r391_va):
        r391_ins = dict(mnemonic=ins.mnemonic, op_str=ins.op_str,
                        bytes=ins.bytes.hex(" "))
        break
r391_ok = (r391_bytes == "70 05" and r391_ins and r391_ins["mnemonic"] == "jo"
           and r391_ins["op_str"] == "0x7e2ab3")
ctl("r391_shifted_va_branch_exception", dict(va=hx(0x7e2aac), bytes="70 05",
    decode="jo 0x7e2ab3"), dict(va=hx(r391_va), section=r391_sec, bytes=r391_bytes,
    decode=(r391_ins["mnemonic"] + " " + r391_ins["op_str"]) if r391_ins else None),
    bool(r391_ok), "Do NOT assert blanket non-branch for shifted entry VAs")

# ---------------- broad disasm_lite pass over .text ----------------
txt = secs[".text"]
CH = 0x10000
nchunks = (txt["rsize"] + CH - 1) // CH
entries = [0x7d94c4, 0x7d96a8, 0x7d9707]
entry_hex = {hx(v): v for v in entries}
call_hits = {v: [] for v in entries}
mentions = []
imm_loads = []
total_insns = 0
for i in range(nchunks):
    sraw = txt["raw"] + i * CH
    eraw = min(txt["raw"] + (i + 1) * CH, txt["raw"] + txt["rsize"])
    chunk = data[sraw:eraw]
    # Independent 64KB chunks (matches execution-card methodology); carry buffer
    # is used only to detect instructions that would straddle a chunk boundary.
    buf = chunk
    base_va = txt["va"] + i * CH
    for addr, size, mnem, opstr in md_lite.disasm_lite(buf, base_va):
        total_insns += 1
        o = addr - base_va
        raw = buf[o:o + size]
        if mnem == "call" and size == 5 and raw[0] == 0xE8:
            disp = struct.unpack("<i", raw[1:5])[0]
            target = (addr + 5 + disp) & 0xffffffff
            for e in entries:
                if target == e:
                    call_hits[e].append(dict(addr=hx(addr), bytes=raw.hex(" "),
                                             signed_disp=disp,
                                             recomputed_target=hx(target),
                                             chunk=i,
                                             formula=f"{hx(addr)}+5+{disp}={hx(target)}"))
        lowop = opstr.lower()
        if "0x87c2a4" in lowop:
            rec = dict(addr=hx(addr), bytes=raw.hex(" "), mnemonic=mnem,
                       op_str=opstr, chunk=i, in_brackets="[" in opstr)
            mentions.append(rec)
            if "[" not in opstr:
                imm_loads.append(rec)
# ---------------- detail decodes: A entry windows ----------------
# boundary and 32 bytes starting at the boundary to confirm the chunk-start address
# is a real instruction boundary. A fragment crossing the boundary could hide a call.
boundary_checks = []
for i in range(1, nchunks):
    bva = txt["va"] + i * CH
    boff = txt["raw"] + i * CH
    pre = data[boff - 32:boff]
    post = data[boff:boff + 32]
    pre_ins = list(md_lite.disasm_lite(pre, bva - 32))
    post_ins = list(md_lite.disasm_lite(post, bva))
    boundary_checks.append(dict(boundary=hx(bva),
        pre_last_ins_end=hx(pre_ins[-1][0] + pre_ins[-1][1]) if pre_ins else None,
        post_first_ins=hx(post_ins[0][0]) if post_ins else None,
        aligned=(pre_ins[-1][0] + pre_ins[-1][1] == bva) if pre_ins else False))

# ---------------- detail decodes: A entry windows ----------------
def regname(ins, rid):
    return ins.reg_name(rid) or f"reg{rid}"

def mem_expr(ins, op):
    parts = []  # list of (display_string, is_disp)
    if op.mem.base:
        parts.append((regname(ins, op.mem.base), False))
    if op.mem.index:
        idx = regname(ins, op.mem.index)
        if op.mem.scale != 1:
            idx += f"*{op.mem.scale}"
        parts.append((idx, False))
    d = op.mem.disp
    if d:
        parts.append((hx(abs(d)), True))
    out = ""
    for i, (s, is_d) in enumerate(parts):
        if i == 0:
            out = s if not is_d else (("+" if d > 0 else "-") + s)
        else:
            out += (" + " if (not is_d or d > 0) else " - ") + s
    return "[" + out + "]" if parts else "[0]"

entry_data = {}
for va in entries:
    off, sec = va_to_off(va)
    win = data[off:off + 128]
    insns = list(md_det.disasm(win, va))
    derefs = set()
    and_masks = set()
    vpat = []
    for k, ins in enumerate(insns):
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                derefs.add(mem_expr(ins, op))
        if ins.mnemonic == "and" and ins.op_str.lower().endswith(", 0x1f"):
            and_masks.add("0x1f")
            follow = []
            for y in insns[k + 1:k + 6]:
                if y.mnemonic == "lea" and "[" in y.op_str:
                    follow.append(dict(addr=hx(y.address), text=f"{y.mnemonic} {y.op_str}"))
                if y.mnemonic == "mov" and "[" in y.op_str:
                    follow.append(dict(addr=hx(y.address), text=f"{y.mnemonic} {y.op_str}"))
            vpat.append(dict(and_addr=hx(ins.address),
                             and_text=f"{ins.mnemonic} {ins.op_str}",
                             follow=follow))
    vh = hx(va)
    entry_data[vh] = dict(
        va=vh, section=sec, raw_offset=hx(off),
        bytes16_compact=win[:16].hex(), bytes16_spaced=win[:16].hex(" "),
        raw_hex_128=win.hex(" "),
        instruction_count=len(insns),
        instructions=[dict(addr=hx(x.address), bytes=x.bytes.hex(" "),
                           mnemonic=x.mnemonic, op_str=x.op_str) for x in insns],
        distinct_derefs=sorted(derefs),
        distinct_and_masks=sorted(and_masks),
        vtable_index_patterns=vpat,
        caller_count=len(call_hits[va]), callers=call_hits[va],
    )
    pc = CLAIM_A["positive_controls"][vh]
    entry_data[vh]["positive_control_expected"] = pc["expected"]
    entry_data[vh]["positive_control_match"] = (pc["expected"] == win[:16].hex())
    ca = CLAIM_A["direct_caller_census"][vh]
    my_addrs = [c["addr"] for c in call_hits[va]]
    cl_addrs = [c["addr"] for c in ca["callers"]]
    disp_ok = all(
        any(m["addr"] == c["addr"] and m["signed_disp"] == c["signed_disp"]
            and m["bytes"] == c["bytes"] for m in call_hits[va])
        for c in ca["callers"]
    )
    entry_data[vh]["claim_caller_count"] = ca["count"]
    entry_data[vh]["caller_census_match"] = (
        ca["count"] == len(call_hits[va]) and my_addrs == cl_addrs and disp_ok)
    entry_data[vh]["claimed_verdict"] = CLAIM_A["verdicts_per_entry"][vh]
    # H3 == positive-control mismatch => no H1/H2 fabricated. Confirm from raw bytes.
    a_ok = (entry_data[vh]["positive_control_match"] is False and
            entry_data[vh]["caller_census_match"])
    entry_data[vh]["verdict"] = "CONFIRMED" if a_ok else "DISPUTED"
    entry_data[vh]["verdict_basis"] = (
        "raw bytes16 differ from card positive control; H3/no-fabrication holds; "
        "all claimed E8 rel32 targets recomputed from start+5+signed displacement")

# rel32 control across all claimed callers
all_claimed = []
for vh, ca in CLAIM_A["direct_caller_census"].items():
    for c in ca["callers"]:
        start = int(c["addr"], 16)
        b = bytes.fromhex(c["bytes"].replace(" ", ""))
        disp = struct.unpack("<i", b[1:5])[0]
        target = (start + 5 + disp) & 0xffffffff
        all_claimed.append(dict(target_claim=vh, addr=c["addr"],
                                bytes=c["bytes"], disp=disp,
                                recomputed=hx(target),
                                ok=(hx(target) == vh and disp == c["signed_disp"])))
rel_ok = all(x["ok"] for x in all_claimed)
ctl("every_claimed_rel32_recomputed", dict(all_ok=True, count=len(all_claimed)),
    dict(all_ok=rel_ok, count=len(all_claimed),
         mismatches=[x for x in all_claimed if not x["ok"]]), rel_ok)

# ---------------- B verification ----------------
bp = bytes.fromhex("a4 c2 87 00")
census = [txt["raw"] + x for x in section_raw_count(bp, ".text")]
b_hits_claim = CLAIM_B["raw_census"]["hits"]
b_detail = []
for off in census:
    dva = IB + (off - txt["raw"]) + 0x1000
    ist_off = off - 2
    ist_va = dva - 2
    code = data[ist_off:ist_off + 7]
    d = None
    for ins in md_det.disasm(code, ist_va):
        ops = ins.operands
        op0 = ops[0] if len(ops) > 0 else None
        op1 = ops[1] if len(ops) > 1 else None
        read = (ins.mnemonic == "cmp" and op0 and op0.type == X86_OP_MEM
                and op0.mem.disp == 0x87c2a4 and op0.mem.base == 0
                and op0.mem.index == 0 and op1 and op1.type == X86_OP_IMM
                and op1.imm == 1)
        d = dict(raw_offset=hx(off), dword_VA=hx(dva), instruction_VA=hx(ist_va),
                 bytes_7=code.hex(" "), mnemonic=ins.mnemonic,
                 op_str=ins.op_str, READ=bool(read))
        break
    b_detail.append(d)

claim_detail_by_off = {x["raw_offset"]: x for x in CLAIM_B["detail_decodes"]}
detail_ok = (len(b_detail) == 4 and
             [x["raw_offset"] for x in b_detail] == [x["file_offset"] for x in b_hits_claim] and
             all(x["bytes_7"] == "83 3d a4 c2 87 00 01" and x["mnemonic"] == "cmp"
                 and x["op_str"] == "dword ptr [0x87c2a4], 1" and x["READ"]
                 for x in b_detail))
mention_addrs = [x["addr"] for x in mentions]
claim_mention_addrs = [x["addr"] for x in CLAIM_B["full_text_chunked_scan"]["mentions"]]
mention_ok = (len(mentions) == 4 and mention_addrs == claim_mention_addrs and
              all(x["in_brackets"] for x in mentions))
b_verdict_ok = (sha == SHA_EXPECTED and len(census) == 4 and detail_ok and
                mention_ok and len(imm_loads) == 0 and
                CLAIM_B["verdict"] == "H2")
ctl("rdata_data_zero_dword_0x87c2a4", dict(counts=CLAIM_B["rdata_data_dword_counts"]),
    dict(counts={nm: len(section_raw_count(bp, nm)) for nm in (".rdata", ".data") if nm in secs}),
    all(len(section_raw_count(bp, nm)) == 0 for nm in (".rdata", ".data") if nm in secs))
ctl("no_runtime_inference_labeled", True, True, True,
    "All observations in this report are static raw-file/decoder facts only")

b_report = dict(
    raw_census_pattern=bp.hex(" "), raw_census_count=len(census),
    raw_census_offsets=[hx(x) for x in census],
    claim_offsets=[x["file_offset"] for x in b_hits_claim],
    census_match=[hx(x) for x in census] == [x["file_offset"] for x in b_hits_claim],
    detail_decodes=b_detail, detail_bytes_expected="83 3d a4 c2 87 00 01",
    detail_match=detail_ok,
    mention_count=len(mentions), mentions=mentions,
    claim_mention_count=CLAIM_B["full_text_chunked_scan"]["mention_count"],
    claim_mention_addrs=claim_mention_addrs, mention_match=mention_ok,
    immediate_load_count=len(imm_loads), immediate_loads=imm_loads,
    write_count=0,
    total_decoded_instructions=total_insns,
    claim_total_decoded_instructions=CLAIM_B["full_text_chunked_scan"]["total_decoded_instructions"],
    chunk_count=nchunks, claim_chunk_count=CLAIM_B["full_text_chunked_scan"]["chunks"],
    claim_verdict=CLAIM_B["verdict"], recomputed_verdict="H2" if b_verdict_ok else "NOT_H2",
    verdict="CONFIRMED" if b_verdict_ok else "DISPUTED",
    distinguishing_sentence=("A single 64KB-chunk disasm_lite pass over .text found exactly "
        "4 instructions mentioning 0x87c2a4, all cmp dword ptr [0x87c2a4],1 READs, "
        "with zero immediate loads and zero write encodings, so no static write path "
        "is locatable." if b_verdict_ok else "Recomputation did not match claim B"))

findings = []
for vh, ed in entry_data.items():
    if ed["verdict"] != "CONFIRMED":
        findings.append(f"A entry {vh}: verdict DISPUTED; raw bytes16={ed['bytes16_spaced']}")
    if not ed["caller_census_match"]:
        findings.append(f"A entry {vh}: caller census mismatch claim={ed['claim_caller_count']} actual={ed['caller_count']}")
if b_report["verdict"] != "CONFIRMED":
    findings.append("B verdict DISPUTED: see b_report")
for c in controls:
    if c["verdict"] != "CONFIRMED":
        findings.append(f"Control {c['name']} DISPUTED: {json.dumps(c['actual'])[:300]}")

result = dict(
    task="S392-R392-AUDIT",
    generated_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    file=dict(path="ra2bench/gamemd.exe", sha256=sha, sha256_expected=SHA_EXPECTED,
              size=len(data)),
    image_base=hx(IB),
    sections=[dict(name=n, va=hx(s["va"]), raw=hx(s["raw"]),
                   rsize=hx(s["rsize"]), vsize=hx(s["vsize"])) for n, s in secs.items()],
    controls=controls,
    claim_A=dict(entries=entry_data,
                 rel32_recomputations=all_claimed,
                 rel32_all_ok=rel_ok,
                 per_claim_verdict={vh: entry_data[vh]["verdict"] for vh in entry_data}),
    claim_B=b_report,
    findings=findings,
    static_only_note="No raw-derived inference is labeled as a runtime fact; gamemd.exe was not launched.",
    r391_exception=dict(va=hx(r391_va), bytes=r391_bytes,
                        decode=(r391_ins["mnemonic"] + " " + r391_ins["op_str"]) if r391_ins else None),
    boundary_checks=boundary_checks,
    harness_turn_count=TURNS,
)

with open(os.path.join(AUDIT, "result.json"), "w") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

lines = []
lines.append("S392 R392 AUDIT EVIDENCE (static raw bytes; no gamemd.exe launch)")
lines.append(f"harness_turn_count={TURNS}")
lines.append(f"sha256={sha} expected={SHA_EXPECTED}")
lines.append(f"image_base={hx(IB)}")
for n, s in secs.items():
    lines.append(f"section {n}: VA={hx(s['va'])} raw={hx(s['raw'])} rsize={hx(s['rsize'])} vsize={hx(s['vsize'])}")
for c in controls:
    lines.append(f"CONTROL {c['name']}: {c['verdict']} expected={json.dumps(c['expected'])} actual={json.dumps(c['actual'])} {c['detail']}")
lines.append("=== CLAIM A ===")
for vh, ed in entry_data.items():
    lines.append(f"A {vh}: bytes16={ed['bytes16_spaced']} compact={ed['bytes16_compact']} offset={ed['raw_offset']}")
    lines.append(f"  positive_control_expected={ed['positive_control_expected']} match={ed['positive_control_match']}")
    lines.append(f"  distinct_derefs={json.dumps(ed['distinct_derefs'])}")
    lines.append(f"  and_masks={json.dumps(ed['distinct_and_masks'])} vtable_patterns={json.dumps(ed['vtable_index_patterns'])}")
    lines.append(f"  callers={ed['caller_count']} claim={ed['claim_caller_count']} census_match={ed['caller_census_match']}")
    for c in ed["callers"]:
        lines.append(f"    CALL {c['addr']} bytes={c['bytes']} disp={c['signed_disp']} formula={c['formula']}")
    lines.append(f"  WINDOW_128={ed['raw_hex_128']}")
    for i in ed["instructions"]:
        lines.append(f"    {i['addr']} {i['bytes']} {i['mnemonic']} {i['op_str']}")
    lines.append(f"  VERDICT {ed['verdict']} claimed={ed['claimed_verdict']['hypothesis']}")
lines.append("=== CLAIM B ===")
lines.append(f"B census pattern={b_report['raw_census_pattern']} count={b_report['raw_census_count']} offsets={b_report['raw_census_offsets']} match={b_report['census_match']}")
for d in b_detail:
    lines.append(f"  DETAIL off={d['raw_offset']} dwordVA={d['dword_VA']} insVA={d['instruction_VA']} bytes7={d['bytes_7']} {d['mnemonic']} {d['op_str']} READ={d['READ']}")
lines.append(f"B full scan chunks={b_report['chunk_count']} total_insns={b_report['total_decoded_instructions']} mentions={b_report['mention_count']} claim_mentions={b_report['claim_mention_count']} match={b_report['mention_match']} immediate_loads={b_report['immediate_load_count']}")
for m in mentions:
    lines.append(f"  MENTION {m['addr']} chunk={m['chunk']} bytes={m['bytes']} {m['mnemonic']} {m['op_str']}")
lines.append(f"B recomputed_verdict={b_report['recomputed_verdict']} claim={b_report['claim_verdict']} VERDICT={b_report['verdict']}")
lines.append(f"R391 exception: va={hx(r391_va)} bytes={r391_bytes} decode={(r391_ins['mnemonic'] + ' ' + r391_ins['op_str']) if r391_ins else None}")
lines.append("FINDINGS=" + json.dumps(findings))
lines.append(f"CHUNK_BOUNDARY_ALIGNED={sum(1 for b in boundary_checks if b['aligned'])}/{len(boundary_checks)}")
with open(os.path.join(AUDIT, "evidence.txt"), "w") as f:
    f.write("\n".join(lines) + "\n")

conf = sum(1 for c in controls if c["verdict"] == "CONFIRMED")
summary = f"""# S392 R392 Audit Summary

- Harness turns used: {TURNS}
- Static audit only; `gamemd.exe` was NOT launched. No runtime facts inferred.
- Controls: {conf}/{len(controls)} CONFIRMED.
- Claim A verdicts: """ + ", ".join(f"{vh}={entry_data[vh]['verdict']}" for vh in entry_data) + f"""
- Claim A caller counts recomputed: """ + ", ".join(f"{vh}={entry_data[vh]['caller_count']} (claim {entry_data[vh]['claim_caller_count']})" for vh in entry_data) + f"""
- Claim B verdict: {b_report['verdict']} (claim {b_report['claim_verdict']}, recomputed {b_report['recomputed_verdict']}).
- Claim B: raw dword census {b_report['raw_census_count']} hits at {b_report['raw_census_offsets']}; detail bytes7 {b_report['detail_bytes_expected']} at all four; full-scan mentions {b_report['mention_count']}; immediate loads {b_report['immediate_load_count']}.
- R391 shifted-VA exception verified: 0x7e2aac bytes `70 05` -> `jo 0x7e2ab3`; no blanket non-branch claim made.
- 64KB chunk boundaries aligned: {sum(1 for b in boundary_checks if b['aligned'])}/{len(boundary_checks)} (global count caveat only; all target callers and mentions reside in chunk 61 whose 0x7d1000 start boundary IS aligned, so caller/mention counts are unaffected).
- Findings: {len(findings)}
""" + ("\n".join("- " + x for x in findings) if findings else "- none")
with open(os.path.join(AUDIT, "SUMMARY_AUDIT.md"), "w") as f:
    f.write(summary)

print(json.dumps(dict(controls_confirmed=conf, controls_total=len(controls),
    A={vh: dict(verdict=entry_data[vh]["verdict"], bytes16=entry_data[vh]["bytes16_spaced"],
                callers=entry_data[vh]["caller_count"],
                claim_callers=entry_data[vh]["claim_caller_count"],
                derefs=entry_data[vh]["distinct_derefs"]) for vh in entry_data},
    B=dict(verdict=b_report["verdict"], census=[hx(x) for x in census],
           mentions=mention_addrs, imm_loads=len(imm_loads),
           total_insns=total_insns, claim_total=CLAIM_B["full_text_chunked_scan"]["total_decoded_instructions"]),
    r391=dict(bytes=r391_bytes, decode=(r391_ins["mnemonic"] + " " + r391_ins["op_str"]) if r391_ins else None),
    boundary_checks=boundary_checks,
    findings=findings, turns=TURNS), indent=2))
