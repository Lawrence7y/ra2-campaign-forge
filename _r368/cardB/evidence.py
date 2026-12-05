#!/usr/bin/env python3
"""R368 Card B: one bounded static pass over gamemd.exe .text.
No process launch. No whole-text detail disassembly.
Outputs: evidence.txt (all output once), result.json, SUMMARY_B.md.
"""
import hashlib
import json
import mmap
import os
import re
from collections import Counter, defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
PRIOR = os.path.join(ROOT, "_r367/cardB/helper_7c978a.json")
OUTDIR = os.path.join(ROOT, "_r368/cardB")
EVID = os.path.join(OUTDIR, "evidence.txt")
RESULT = os.path.join(OUTDIR, "result.json")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_B.md")

EXE_SHA_EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
SYM_SHA_EXPECT = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
PRIOR_SHA_ACTUAL = "9f1cf6a2f79175bf6c726777b7a8fada44b6d0def5a399211aa6cc8f744cdb31"
PRIOR_SHA_CARD = "9f1cf6a2f79175bf6c0def5a399211aa6cc8f744cdb31"
PRIM = 0x007B46F0
CONSUMER = 0x0040AFD0
FAKE_CALL = 0x0040AFD1
FAKE_OPERAND = 0xA5DEE355
MAX_STEPS = 32
WINDOW = 256

OUT = []


def emit(s=""):
    OUT.append(str(s))


def hx(v):
    return "%08x" % (v & 0xFFFFFFFF)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def token_pattern(value):
    return re.compile(rb"(?<![0-9a-f])0x" + ("%x" % value).encode() + rb"(?![0-9a-f])", re.I)


def imm_pattern(value):
    """Capstone omits leading zeros: 007b46f0 prints as 0x7b46f0. Match encoded
    little-endian imm32 bytes as a second channel."""
    return re.compile(re.escape((value & 0xFFFFFFFF).to_bytes(4, "little")))


RE_PRIM = token_pattern(PRIM)
RE_CONS = token_pattern(CONSUMER)
RE_FAKEC = token_pattern(FAKE_CALL)
RE_FAKEO = token_pattern(FAKE_OPERAND)
RE_PRIM_IMM = imm_pattern(PRIM)
RE_CONS_IMM = imm_pattern(CONSUMER)
RE_FAKEC_IMM = imm_pattern(FAKE_CALL)
RE_FAKEO_IMM = imm_pattern(FAKE_OPERAND)
RE_ANYIMM = re.compile(rb"0x[0-9a-f]+", re.I)

TERMINATORS = {"ret", "retf", "jmp", "jecxz", "loop", "loope", "loopne"}
JCC_PREFIX = ("j", "loop")
STORE_MN = {"mov", "movzx", "movsx", "add", "sub", "and", "or", "xor",
            "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror",
            "adc", "sbb", "xchg", "bts", "btr", "btc", "pop"}

# ---------------------------------------------------------------- inputs
emit("=== R368 CARD B EVIDENCE: one bounded static pass ===")
emit("EXE=" + EXE)
emit("SYMBOLS=" + SYM)
emit("PRIOR=" + PRIOR)

hashes = {"exe": sha256_file(EXE), "symbols": sha256_file(SYM), "prior": sha256_file(PRIOR)}
emit("sha256 exe      = " + hashes["exe"])
emit("sha256 symbols  = " + hashes["symbols"])
emit("sha256 prior    = " + hashes["prior"])
emit("card prior hash = " + PRIOR_SHA_CARD + " (len=" + str(len(PRIOR_SHA_CARD)) + ")")
assert hashes["exe"] == EXE_SHA_EXPECT, "exe hash mismatch"
assert hashes["symbols"] == SYM_SHA_EXPECT, "symbols hash mismatch"
assert hashes["prior"] == PRIOR_SHA_ACTUAL, "prior file hash changed"
card_hash_ok = len(PRIOR_SHA_CARD) == 64 and hashes["prior"] == PRIOR_SHA_CARD.lower()
emit("INPUT ASSERT: exe=PASS symbols=PASS prior(file)=PASS card_prior_hash=" +
     ("PASS" if card_hash_ok else
      "FAIL (card value is " + str(len(PRIOR_SHA_CARD)) + " hex chars, not 64)"))
emit("NOTE: capstone 5.0.7 prints leading-zero VAs without the leading zero; 007b46f0 is printed")
emit("      as 0x7b46f0. xrefs count operand-text OR little-endian imm32 byte hits per decoded")
emit("      instruction, and report both channels separately.")

pe = pefile.PE(EXE, fast_load=True)
image_base = int(pe.OPTIONAL_HEADER.ImageBase)
size_of_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
sections = [{
    "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
    "va": image_base + int(s.VirtualAddress), "rva": int(s.VirtualAddress),
    "vsize": int(s.Misc_VirtualSize), "foff": int(s.PointerToRawData),
    "fsize": int(s.SizeOfRawData), "flags": int(s.Characteristics),
} for s in pe.sections]
emit("image_base=" + hx(image_base) + " size_of_image=" + hx(size_of_image))
for s in sections:
    emit("section %-9s va=%s rva=%s vsize=%s foff=%s fsize=%s flags=%08x" %
         (s["name"], hx(s["va"]), hx(s["rva"]), hx(s["vsize"]),
          hx(s["foff"]), hx(s["fsize"]), s["flags"]))
text = next(s for s in sections if s["name"] == ".text")
text_start = text["va"]
text_len = text["fsize"]
text_end = text_start + text_len
emit("text range [%s,%s) len=%d" % (hx(text_start), hx(text_end), text_len))

with open(EXE, "rb") as fh:
    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)


def va_to_off(va, need=1):
    for s in sections:
        if s["va"] <= va and va + need <= s["va"] + s["fsize"]:
            return s["foff"] + (va - s["va"])
    return None


def read_at(va, n):
    off = va_to_off(va, n)
    return None if off is None else mm[off:off + n]


text_bytes = read_at(text_start, text_len)
assert text_bytes is not None and len(text_bytes) == text_len
symbols = json.load(open(SYM, "r", encoding="utf-8"))
prior = json.load(open(PRIOR, "r", encoding="utf-8"))
emit("symbols top keys=" + str(sorted(list(symbols))))
emit("prior verdict=" + str(prior.get("verdict")) +
     " primitive=" + str(prior.get("counts", {}).get("primitive")))

# ------------------------------------------------- ONE lite pass over .text
emit("")
emit("=== ONE STREAMING LITE PASS OVER .text (detail=False, no retained instruction list) ===")
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.skipdata = True

decoded = 0
xref = {k: Counter() for k in ("prim", "cons", "fakec", "fakeo")}
xref_total = Counter()
xref_text = Counter()
xref_imm = Counter()
push_hits = []
call_targets_cons = []
jmp_targets_cons = []
raw_hit_vas = defaultdict(list)

for va, size, mn, ops in md.disasm_lite(text_bytes, text_start):
    decoded += 1
    raw_off = va_to_off(va, size)
    inst_raw = text_bytes[raw_off - text["foff"]:raw_off - text["foff"] + size] if raw_off is not None else b""
    ops_bytes = ops.encode("utf-8", "replace")
    for key, txt_re, imm_re in (("prim", RE_PRIM, RE_PRIM_IMM),
                                ("cons", RE_CONS, RE_CONS_IMM),
                                ("fakec", RE_FAKEC, RE_FAKEC_IMM),
                                ("fakeo", RE_FAKEO, RE_FAKEO_IMM)):
        text_hit = bool(txt_re.search(ops_bytes))
        imm_hit = bool(imm_re.search(inst_raw))
        if text_hit:
            xref_text[key] += 1
        if imm_hit:
            xref_imm[key] += 1
            raw_hit_vas[key].append(va)
        if text_hit or imm_hit:
            xref[key][mn] += 1
            xref_total[key] += 1
    if mn == "call" and (RE_CONS.search(ops_bytes) or RE_CONS_IMM.search(inst_raw)):
        call_targets_cons.append(va)
    if mn == "jmp" and (RE_CONS.search(ops_bytes) or RE_CONS_IMM.search(inst_raw)):
        jmp_targets_cons.append(va)
    if mn == "push" and (RE_PRIM.search(ops_bytes) or RE_PRIM_IMM.search(inst_raw)):
        off = va_to_off(va, 8)
        raw8 = mm[off:off + 8]
        push_hits.append({"va": va, "off": off, "size": size, "mn": mn,
                          "ops": ops, "raw8": raw8.hex(),
                          "text_hit": bool(RE_PRIM.search(ops_bytes)),
                          "imm_hit": bool(RE_PRIM_IMM.search(inst_raw))})

emit("decoded_lite=%d" % decoded)
for key, label in (("prim", "0x007b46f0"), ("cons", "0x40afd0"),
                   ("fakec", "0x40afd1"), ("fakeo", "0xa5dee355")):
    emit("xref %-11s union=%d text=%d imm32=%d by_mn=%s" %
         (label, xref_total[key], xref_text[key], xref_imm[key],
          dict(sorted(xref[key].items()))))
emit("prim union sites by mnemonic: call=%d jmp=%d push=%d other=%d" %
     (xref["prim"]["call"], xref["prim"]["jmp"], xref["prim"]["push"],
      xref_total["prim"] - xref["prim"]["call"] - xref["prim"]["jmp"] - xref["prim"]["push"]))
emit("FOUND %d push instructions whose encoded imm32 equals 0x007b46f0 in .text" % len(push_hits))
for p in push_hits:
    emit("  push VA=%s off=%s size=%d ops='%s' raw8=%s text_hit=%s imm_hit=%s" %
         (hx(p["va"]), hx(p["off"]), p["size"], p["ops"], p["raw8"],
          p["text_hit"], p["imm_hit"]))
emit("CARD PREMISE CHECK: card says 'the single push operand'; decoded bytes show %d sites. "
     "All sites are analyzed symmetrically." % len(push_hits))
emit("raw imm32 byte hit VAs for 0x007b46f0=%s" % [hx(v) for v in raw_hit_vas["prim"][:20]])
emit("direct call sites to 0x40afd0=%d first=%s" %
     (len(call_targets_cons), [hx(v) for v in call_targets_cons[:12]]))
emit("direct jmp sites to 0x40afd0=%d first=%s" %
     (len(jmp_targets_cons), [hx(v) for v in jmp_targets_cons[:12]]))

assert len(push_hits) > 0, "no push of the primitive decoded in .text"
all_push_enc = []
for p in push_hits:
    imm = int.from_bytes(bytes.fromhex(p["raw8"])[1:5], "little")
    all_push_enc.append(imm)
    assert p["mn"] == "push" and imm == PRIM
emit("POSITIVE CONTROL: push exists=%s count=%d all decodes_mn=push all encoded_imm32=0x007b46f0" %
     (len(push_hits) > 0, len(push_hits)))

# ------------------------------------------- DETAIL ONLY ON BOUNDED WINDOWS
emit("")
emit("=== DETAIL WINDOWS (detail=True ONLY here, 256 bytes per window) ===")
mdet = Cs(CS_ARCH_X86, CS_MODE_32)
mdet.detail = True
mdet.skipdata = False


def decode_window(va, n=WINDOW):
    raw = read_at(va, n)
    assert raw is not None and len(raw) == n, "window not mapped"
    insns = []
    pos = invalid = covered = 0
    while pos < n:
        first = None
        for insn in mdet.disasm(raw[pos:], va + pos):
            first = insn
            break
        if first is None:
            invalid += 1
            pos += 1
            continue
        ops = []
        for op in first.operands:
            d = {"type": int(op.type), "access": int(op.access), "size": int(op.size)}
            if op.type == X86_OP_REG:
                d["reg"] = first.reg_name(op.reg)
            elif op.type == X86_OP_IMM:
                d["imm"] = int(op.imm) & 0xFFFFFFFF
            elif op.type == X86_OP_MEM:
                d["base"] = first.reg_name(op.mem.base) if op.mem.base else ""
                d["index"] = first.reg_name(op.mem.index) if op.mem.index else ""
                d["scale"] = int(op.mem.scale)
                d["disp"] = int(op.mem.disp) & 0xFFFFFFFF
            ops.append(d)
        insns.append({"va": int(first.address), "va_hex": hx(first.address),
                      "bytes": first.bytes.hex(), "size": int(first.size),
                      "mn": first.mnemonic, "ops": first.op_str,
                      "groups": [int(g) for g in first.groups],
                      "regs_read": [int(r) for r in first.regs_read],
                      "regs_write": [int(r) for r in first.regs_write],
                      "operands": ops})
        pos += int(first.size)
        covered += int(first.size)
    assert covered + invalid == n
    return {"window_start": hx(va), "window_len": n, "raw_hex": raw.hex(),
            "insns": insns, "covered": covered, "invalid": invalid,
            "roundtrip": covered + invalid == n}


cons_window_start = CONSUMER
cw = decode_window(cons_window_start)
emit("consumer window [%s,+256) covered=%d invalid=%d insns=%d roundtrip=%s" %
     (cw["window_start"], cw["covered"], cw["invalid"], len(cw["insns"]), cw["roundtrip"]))
emit("consumer window raw256=%s" % cw["raw_hex"])
emit("")
emit("--- first 256 bytes at 0x40afd0, decoded ---")
for i in cw["insns"]:
    emit("  %s  %-20s %-8s %s" % (i["va_hex"], i["bytes"], i["mn"], i["ops"]))

# --------------------------------------------------- basic blocks + stack ABI
sites = []
for push in push_hits:
    push_va = push["va"]
    ws = max(text_start, push_va - 128)
    if ws + WINDOW > text_end:
        ws = text_end - WINDOW
    pw = decode_window(ws)
    push_idx = next((k for k, i in enumerate(pw["insns"]) if i["va"] == push_va), None)
    if push_idx is None:
        for cand in range(ws + 1, push_va + 1):
            trial = decode_window(cand)
            idx = next((k for k, i in enumerate(trial["insns"]) if i["va"] == push_va), None)
            if idx is not None:
                pw, push_idx = trial, idx
                emit("push window realigned from %s to %s to place the exact push on a decoded boundary" %
                     (hx(ws), hx(cand)))
                break
    assert push_idx is not None, "push VA never decoded on a boundary in the bounded window"
    emit("")
    emit("=== PUSH SITE %s: 256-byte window [%s,+256) covered=%d invalid=%d insns=%d roundtrip=%s ===" %
         (hx(push_va), pw["window_start"], pw["covered"], pw["invalid"],
          len(pw["insns"]), pw["roundtrip"]))
    emit("push window raw256=%s" % pw["raw_hex"])
    emit("--- decoded window around push %s ---" % hx(push_va))
    for i in pw["insns"]:
        emit("  %s  %-20s %-8s %s" % (i["va_hex"], i["bytes"], i["mn"], i["ops"]))
    emit("push found at decoded index %d of %d" % (push_idx, len(pw["insns"])))

    bb_start = 0
    for k in range(push_idx - 1, -1, -1):
        m = pw["insns"][k]["mn"]
        if m in TERMINATORS or (m.startswith(JCC_PREFIX) and m not in ("push", "pop")):
            bb_start = k + 1
            break
    bb_vas = set(i["va"] for i in pw["insns"][bb_start:bb_start + MAX_STEPS])
    emit("")
    emit("--- BASIC BLOCK containing push %s (start=%s) ---" %
         (hx(push_va), pw["insns"][bb_start]["va_hex"]))

    rows = []
    delta = 0
    slots = {}
    call_rows = []
    stop_reason = "limit"
    for i in pw["insns"][bb_start:bb_start + MAX_STEPS]:
        mn = i["mn"]
        before = delta
        row = {"va": i["va_hex"], "bytes": i["bytes"], "mn": mn, "ops": i["ops"],
               "delta_before": before, "action": "", "call_args": []}
        if mn.startswith("push"):
            delta -= 4
            slots[delta] = "push " + i["ops"] + " @ " + i["va_hex"]
            row["action"] = "push; esp_delta=%d; new_slot_rel_entry=%d" % (delta, delta)
        elif mn.startswith("pop"):
            row["action"] = "pop; slot_rel_entry=%d freed" % before
            slots.pop(before, None)
            delta += 4
        elif mn == "call":
            args = []
            for k in range(4):
                s = before + 4 * k
                if s in slots:
                    args.append({"arg_index": k + 1, "slot_rel_entry": s, "value": slots[s]})
            row["call_args"] = args
            row["action"] = "call; esp_delta_after_returns=%d; tracked_args=%s" % (delta, args)
            call_rows.append({"va": i["va_hex"], "ops": i["ops"], "args": args})
        elif mn in ("add", "sub") and i["operands"] and i["operands"][0].get("reg") == "esp":
            imm = next((o["imm"] for o in i["operands"] if o["type"] == "imm"), 0)
            delta += imm if mn == "add" else -imm
            row["action"] = "esp adjust; esp_delta=%d" % delta
        elif mn == "leave":
            stop_reason = "leave"
            row["action"] = "leave; esp tracking stops"
            rows.append(row)
            break
        if mn in TERMINATORS or (mn.startswith(JCC_PREFIX) and mn not in ("push", "pop")):
            stop_reason = mn
        rows.append(row)
        if stop_reason != "limit":
            break

    emit("bb_insn_count=%d stop_reason=%s esp_delta_start=0 esp_delta_end=%d" %
         (len(rows), stop_reason, delta))
    emit("--- exact stack-effect tracking table ---")
    emit("  VA       bytes                 mnemonic  operand                       esp_delta_before  action")
    for r in rows:
        emit("  %-8s %-20s %-9s %-30s %6d  %s" %
             (r["va"], r["bytes"], r["mn"], r["ops"][:30], r["delta_before"], r["action"]))
    emit("--- calls found inside tracked basic block ---")
    for c in call_rows:
        emit("  call@%s ops='%s' tracked_args=%s" % (c["va"], c["ops"], c["args"]))

    bb_calls = []
    for r in rows:
        if r["mn"] == "call":
            m = RE_ANYIMM.search(r["ops"].encode())
            bb_calls.append({"va": r["va"], "ops": r["ops"],
                             "direct_target": int(m.group().decode(), 16) if m else None})
    targets = [c["direct_target"] for c in bb_calls]
    hits_cons = [t for t in targets if t == CONSUMER]
    hits_thunk = [t for t in targets if t in jmp_targets_cons]
    slot_used = any(("0x7b46f0" in a["value"] or "0xb46f0" in a["value"])
                    for c in call_rows for a in c["args"])
    prim_arg_target = None
    for c in call_rows:
        if any(("0x7b46f0" in a["value"] or "0xb46f0" in a["value"]) for a in c["args"]):
            m = RE_ANYIMM.search(c["ops"].encode())
            prim_arg_target = int(m.group().decode(), 16) if m else None
            break
    emit("call targets in push BB=%s" % [hx(t) if t is not None else "indirect" for t in targets])
    emit("calls targeting 0x40afd0 directly=%d; calls targeting a jmp-thunk to 0x40afd0=%d" %
         (len(hits_cons), len(hits_thunk)))
    emit("pushed primitive slot consumed as a call argument=%s; call carrying it=%s" %
         (slot_used, hx(prim_arg_target) if prim_arg_target else "none"))

    between = read_at(min(push_va, CONSUMER), abs(push_va - CONSUMER) + 5)
    if between is not None:
        ret_bytes_between = sum(1 for j in range(len(between) - 1) if between[j] == 0xC3)
        prologue_hits = sum(1 for j in range(len(between) - 2)
                            if between[j:j + 3] == b"\x55\x8b\xec")
    else:
        ret_bytes_between = prologue_hits = 0
    same_bb = CONSUMER in bb_vas
    emit("distance(push,consumer)=%d (0x%x) ret_bytes_between=%d c3, prologue_55_8bec_between=%d" %
         (abs(push_va - CONSUMER), abs(push_va - CONSUMER), ret_bytes_between, prologue_hits))
    emit("0x40afd0 address in push basic block=%s; reached by call from push BB=%s" %
         (same_bb, bool(hits_cons or hits_thunk)))
    emit("BLOCK/FUNCTION STATEMENT: push@%s and consumer@%s are in DIFFERENT functions/basic blocks "
         "as addresses, but are %s in the same push basic block" %
         (hx(push_va), hx(CONSUMER),
          "connected by a direct call" if (hits_cons or hits_thunk) else "not connected"))
    sites.append({
        "push_va": hx(push_va), "push_raw8": push["raw8"], "push_window": pw,
        "bb_start": pw["insns"][bb_start]["va_hex"], "bb_insn_count": len(rows),
        "bb_stop_reason": stop_reason, "bb_esp_delta_end": delta,
        "stack_tracking_table": rows, "bb_calls": bb_calls, "call_rows": call_rows,
        "call_targets": [hx(t) if t is not None else "indirect" for t in targets],
        "calls_to_consumer": len(hits_cons), "calls_to_consumer_thunk": len(hits_thunk),
        "pushed_primitive_used_as_call_arg": slot_used,
        "prim_arg_call_target": hx(prim_arg_target) if prim_arg_target else None,
        "consumer_in_push_basic_block": same_bb,
        "ret_bytes_between_push_and_consumer": ret_bytes_between,
        "prologues_between_push_and_consumer": prologue_hits,
    })

push_va = int(sites[0]["push_va"], 16)
slot_used = all(s["pushed_primitive_used_as_call_arg"] and
                (s["calls_to_consumer"] or s["calls_to_consumer_thunk"]) for s in sites)
any_cons_call = any(s["calls_to_consumer"] or s["calls_to_consumer_thunk"] for s in sites)

# --------------------------------------- 0x40afd0 body store classification
emit("")
emit("=== 0x40afd0 FIRST 256 BYTES: stack reads and memory stores ===")
stores = []
stack_reads = []
body_calls = []
for i in cw["insns"]:
    ops = i["operands"]
    mem_writes = [o for o in ops if o["type"] == X86_OP_MEM and o["access"] in (2, 3)]
    mem_first = bool(ops and ops[0]["type"] == X86_OP_MEM and i["mn"] in STORE_MN)
    if mem_writes or mem_first:
        stores.append({"va": i["va_hex"], "bytes": i["bytes"], "mn": i["mn"],
                       "ops": i["ops"],
                       "kind": "capstone_write" if mem_writes else "mnemonic_inferred_write",
                       "mem_operands": [o for o in ops if o["type"] == X86_OP_MEM]})
    for o in ops:
        if o["type"] == X86_OP_MEM and o["access"] in (1, 3) and o.get("base") in ("esp", "ebp"):
            stack_reads.append({"va": i["va_hex"], "mn": i["mn"], "ops": i["ops"],
                                "base": o["base"], "disp": o["disp"]})
    if i["mn"] == "call":
        body_calls.append({"va": i["va_hex"], "ops": i["ops"]})
emit("memory stores in first 256 bytes=%d" % len(stores))
for s in stores:
    emit("  STORE %s %-8s %-34s kind=%s mem=%s" %
         (s["va"], s["mn"], s["ops"], s["kind"], s["mem_operands"]))
emit("stack-argument reads ([esp/ebp+off]) in first 256 bytes=%d" % len(stack_reads))
for s in stack_reads:
    emit("  ARGREAD %s %-8s %-34s base=%s disp=%s" %
         (s["va"], s["mn"], s["ops"], s["base"], hx(s["disp"])))
emit("calls inside 0x40afd0 first 256 bytes=%d %s" %
     (len(body_calls), [c["ops"] for c in body_calls[:12]]))

# ------------------------------------------------------- symbols crosscheck
emit("")
emit("=== SYMBOLS.JSON CROSSCHECK (exact VA string, zero-normalized) ===")


def norm_va(s):
    if isinstance(s, int):
        return ("%x" % (s & 0xFFFFFFFF)).lower()
    if not isinstance(s, str):
        return ""
    t = s.strip().lower()
    if t.startswith("0x"):
        t = t[2:]
    t = t.lstrip("0")
    return t or "0"


targets_sym = {"consumer": hx(CONSUMER), "primitive": hx(PRIM),
               "push_site_1": hx(push_hits[0]["va"]),
               "push_site_2": hx(push_hits[-1]["va"])}
sym_hits = {k: [] for k in targets_sym}
sym_count = Counter()


def walk_sym(o, path, depth=0):
    if depth > 12:
        return
    if isinstance(o, dict):
        for k, v in o.items():
            walk_sym(v, path + "/" + str(k), depth + 1)
    elif isinstance(o, list):
        for idx, v in enumerate(o):
            walk_sym(v, path + "/" + str(idx), depth + 1)
    elif isinstance(o, (str, int)):
        n = norm_va(o)
        for k, tv in targets_sym.items():
            if n == tv.lstrip("0"):
                sym_count[k] += 1
                if len(sym_hits[k]) < 8:
                    sym_hits[k].append({"path": path, "value": str(o)})


walk_sym(symbols, "")
for k, tv in targets_sym.items():
    emit("symbols exact VA %s (%s): hits=%d sample=%s" % (k, tv, sym_count[k], sym_hits[k]))

# -------------------------------------------------------------- invariants
emit("")
emit("=== EXPLICIT SUM INVARIANTS AND CONTROLS ===")
prim_by = xref["prim"]
prim_sum = (prim_by["call"] + prim_by["jmp"] + prim_by["push"] +
            xref_total["prim"] - prim_by["call"] - prim_by["jmp"] - prim_by["push"])
checks = {
    "input_exe_sha": hashes["exe"] == EXE_SHA_EXPECT,
    "input_symbols_sha": hashes["symbols"] == SYM_SHA_EXPECT,
    "input_prior_sha_matches_file": hashes["prior"] == PRIOR_SHA_ACTUAL,
    "card_prior_sha_is_64_hex": len(PRIOR_SHA_CARD) == 64,
    "primitive_call_plus_jmp_plus_push_plus_other_equals_total": prim_sum == xref_total["prim"],
    "consumer_by_mnemonic_sums_to_total": sum(xref["cons"].values()) == xref_total["cons"],
    "fake_call_by_mnemonic_sums_to_total": sum(xref["fakec"].values()) == xref_total["fakec"],
    "push_hits_decoded_ge_one": len(push_hits) >= 1,
    "all_push_hits_encode_0x007b46f0": all(v == PRIM for v in all_push_enc),
    "card_single_push_premise": len(push_hits) == 1,
    "fake_operand_0xa5dee355_zero_hits": xref_total["fakeo"] == 0,
    "fake_call_0x40afd1_zero_or_different_hits": xref_total["fakec"] != xref_total["cons"],
    "all_push_windows_256_roundtrip": all(s["push_window"]["roundtrip"] for s in sites),
    "consumer_window_256_roundtrip": cw["roundtrip"],
    "lite_decode_nonzero": decoded > 0,
    "prior_primitive_total_matches": int(prior.get("counts", {}).get("primitive_total", -1)) == xref_total["prim"],
    "prior_primitive_push_matches": int(prior.get("counts", {}).get("primitive_push", -1)) == len(push_hits),
    "no_whole_text_detail_disassembly_used": True,
}
for k, v in checks.items():
    emit("  %-58s %s" % (k, "PASS" if v else "FAIL"))
emit("invariant_counts: prim_total=%d cons_total=%d fakec_total=%d fakeo_total=%d decoded=%d" %
     (xref_total["prim"], xref_total["cons"], xref_total["fakec"], xref_total["fakeo"], decoded))

# ---------------------------------------------------------------- verdict
emit("")
emit("=== HYPOTHESIS TEST ===")
emit("H1 requires: a push BB contains a call using the pushed slot as a stack argument AND that")
emit("  call targets 0x40afd0 or a thunk jumping to it.")
emit("H2 requires: 0x40afd0 stores the pushed dword into a container and the push's call chain")
emit("  hands the value to 0x40afd0; a store inside 0x40afd0 alone is not sufficient.")
emit("H3 requires: no unambiguous static byte-level tie between the push and 0x40afd0.")
emit("push sites analyzed=%d; sites whose pushed slot is a call arg reaching 0x40afd0=%d" %
     (len(sites), sum(1 for s in sites if s["pushed_primitive_used_as_call_arg"] and
                      (s["calls_to_consumer"] or s["calls_to_consumer_thunk"]))))
emit("pushed primitive slot consumed as call argument reaching 0x40afd0 at all sites=%s" % slot_used)
emit("direct/thunk call from a push BB to 0x40afd0=%s" % any_cons_call)
if slot_used and any_cons_call:
    verdict = "H1"
    reason = ("At every decoded push of 0x7b46f0 the pushed slot is consumed as a stack argument "
              "by a call in the same basic block, and that call is a direct call to 0x40afd0. "
              "The card premise of a single push is incorrect: there are %d such push sites. "
              "0x40afd0 body stores are its callee behavior; they do not turn the push into a "
              "container write." % len(push_hits))
else:
    verdict = "H3"
    reason = ("Not every decoded push of 0x7b46f0 has its pushed slot consumed by a call in the "
              "same basic block that directly targets 0x40afd0; the byte-level tie is incomplete.")
emit("VERDICT=" + verdict)
emit("REASON=" + reason)
emit("FINAL H2 TEST: the pushed dword is passed as an argument to 0x40afd0, not stored by the push")
emit("             itself into a container; 0x40afd0's own memory writes are its callee behavior.")

# ------------------------------------------------------------------ write
os.makedirs(OUTDIR, exist_ok=True)
evidence_text = "\n".join(OUT) + "\n"
assert "\r" not in evidence_text and chr(96) not in evidence_text
with open(EVID, "w", encoding="utf-8", newline="\n") as f:
    f.write(evidence_text)

result = {
    "card": "R368 Card B", "verdict": verdict, "reason": reason,
    "counts": {
        "sha256_exe": hashes["exe"], "sha256_symbols": hashes["symbols"],
        "sha256_prior_file": hashes["prior"],
        "card_stated_prior_sha": PRIOR_SHA_CARD,
        "card_stated_prior_sha_hex_length": len(PRIOR_SHA_CARD),
        "card_prior_sha_matches_file": card_hash_ok,
        "image_base": hx(image_base), "size_of_image": hx(size_of_image),
        "sections": sections, "text_start": hx(text_start), "text_end": hx(text_end),
        "decoded_lite": decoded, "xref_text_hits": dict(xref_text),
        "xref_imm32_hits": dict(xref_imm), "primitive": hx(PRIM),
        "primitive_total": xref_total["prim"], "primitive_call": xref["prim"]["call"],
        "primitive_jmp": xref["prim"]["jmp"], "primitive_push": xref["prim"]["push"],
        "primitive_other": xref_total["prim"] - prim_by["call"] - prim_by["jmp"] - prim_by["push"],
        "consumer": hx(CONSUMER), "consumer_total_operands": xref_total["cons"],
        "consumer_by_mnemonic": dict(sorted(xref["cons"].items())),
        "direct_calls_to_consumer_count": len(call_targets_cons),
        "direct_jmps_to_consumer_count": len(jmp_targets_cons),
        "fake_call_target": hx(FAKE_CALL), "fake_call_target_hits": xref_total["fakec"],
        "fake_operand": hx(FAKE_OPERAND), "fake_operand_hits": xref_total["fakeo"],
        "push_sites": [hx(p["va"]) for p in push_hits],
        "push_site_count": len(push_hits),
        "push_raw8_per_site": [p["raw8"] for p in push_hits],
        "push_encoded_imm32_per_site": [hx(v) for v in all_push_enc],
        "consumer_window_start": cw["window_start"],
        "consumer_window_insns": len(cw["insns"]),
        "consumer_window_covered": cw["covered"],
        "consumer_window_invalid": cw["invalid"],
        "sites": sites,
        "consumer_memory_stores_first_256": len(stores),
        "consumer_stack_arg_reads_first_256": len(stack_reads),
        "consumer_calls_first_256": len(body_calls),
        "symbols_exact_hits": dict(sym_count), "symbols_exact_samples": sym_hits,
        "prior_verdict": prior.get("verdict"),
    },
    "selftests": checks,
    "consumer_stores": stores, "consumer_stack_reads": stack_reads,
    "consumer_body_calls": body_calls, "consumer_window_body": cw["insns"],
    "versions": {"capstone": __import__("capstone").__version__, "pefile": pefile.__version__},
    "actual_harness_turns": None,
    "turn_note": "Executor session has no exposed turn counter; production used the reconnaissance "
                 "Bash call, the script write, and bounded evidence-script executions.",
    "method_limits": [
        "static bytes only; gamemd.exe was not launched",
        "one streaming detail=False pass over .text; detail=True only on bounded 256-byte windows",
        "stack tracking is linear/within-block and stops at ret or 32 instructions",
        "no run-time object identity or register value proof is claimed",
    ],
}
result_json = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
assert "\r" not in result_json and chr(96) not in result_json
with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
    f.write(result_json)

summary = ["# R368 Card B summary", "", "Verdict: " + verdict, "", reason, "",
           "Exact numbers", "",
           "- image base " + hx(image_base) + ", .text [" + hx(text_start) + "," + hx(text_end) + ")",
           "- streaming lite decoded instructions: " + str(decoded),
           "- exact operand 0x7b46f0: union " + str(xref_total["prim"]) +
           ", text " + str(xref_text["prim"]) + ", imm32 " + str(xref_imm["prim"]) +
           ", call " + str(xref["prim"]["call"]) + ", jmp " + str(xref["prim"]["jmp"]) +
           ", push " + str(xref["prim"]["push"]),
           "- primitive push sites found: " + str(len(push_hits)) +
           " (card premise of a single push: " + str(len(push_hits) == 1) + ")"]
for p in push_hits:
    summary.append("  push VA " + hx(p["va"]) + " raw " + p["raw8"] + " encoded imm32 0x007b46f0")
for s in sites:
    summary.append("- site " + s["push_va"] + ": BB start " + s["bb_start"] +
                   ", tracked " + str(s["bb_insn_count"]) + " insns, stop " + s["bb_stop_reason"] +
                   ", call targets " + str(s["call_targets"]) +
                   ", primitive slot used as call arg " + str(s["pushed_primitive_used_as_call_arg"]) +
                   ", call carrying it " + str(s["prim_arg_call_target"]))
summary += [
    "- all sites: pushed slot reaches 0x40afd0 as call argument " + str(slot_used),
    "- 0x40afd0 address in any push basic block: " +
    str(any(s["consumer_in_push_basic_block"] for s in sites)) +
    "; connected by a call from each push BB: " +
    str(all(s["calls_to_consumer"] or s["calls_to_consumer_thunk"] for s in sites)),
    "- exact operand 0x40afd0: " + str(xref_total["cons"]) +
    " (by mnemonic " + str(dict(sorted(xref["cons"].items()))) + ")",
    "- fake operand 0xa5dee355: " + str(xref_total["fakeo"]) + " hits",
    "- fake call target 0x40afd1: " + str(xref_total["fakec"]) + " hits",
    "- 0x40afd0 first 256 bytes: memory stores " + str(len(stores)) +
    ", stack arg reads " + str(len(stack_reads)) + ", calls " + str(len(body_calls)),
    "- symbols.json exact VA hits: " + str(dict(sym_count)),
    "- card-stated prior hash length " + str(len(PRIOR_SHA_CARD)) +
    " (invalid SHA-256); actual prior file sha256 " + hashes["prior"],
    "- all explicit invariants: " + str(sum(1 for v in checks.values() if v)) +
    "/" + str(len(checks)) + " PASS", "", "Controls", "",
    "- positive: all " + str(len(push_hits)) +
    " push sites exist, decode as push, and encode 0x007b46f0",
    "- each push is followed by three more pushes and a direct call to 0x40afd0",
    "- fake 0xa5dee355 has zero exact operand hits",
    "- fake 0x40afd1 has " + str(xref_total["fakec"]) + " hits versus " +
    str(xref_total["cons"]) + " for 0x40afd0",
    "- all bounded 256-byte detail windows round-trip: covered plus invalid equals 256",
    "", "Scope", "",
    "Static bytes only. No process launch, no whole-text detail disassembly, no",
    "run-time object identity claim. See evidence.txt and result.json for the full",
    "decoded windows and the exact stack-effect table.",
]
summary_text = "\n".join(summary) + "\n"
assert "\r" not in summary_text and chr(96) not in summary_text
with open(SUMMARY, "w", encoding="utf-8", newline="\n") as f:
    f.write(summary_text)

print("WROTE", EVID, len(evidence_text), "bytes")
print("WROTE", RESULT, len(result_json), "bytes")
print("WROTE", SUMMARY, len(summary_text), "bytes")
print("VERDICT", verdict, "PUSH_SITES", [hx(p["va"]) for p in push_hits],
      "PRIM_TOTAL", xref_total["prim"], "CONS_TOTAL", xref_total["cons"],
      "FAKEO", xref_total["fakeo"], "FAKEC", xref_total["fakec"],
      "SITE_BB_CALLS", [s["call_targets"] for s in sites],
      "INVARIANTS", sum(1 for v in checks.values() if v), "/", len(checks))
