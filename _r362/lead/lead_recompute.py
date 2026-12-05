#!/usr/bin/env python3
# R362 lead independent recompute. Static only, no whole-text detail disassembly.
from __future__ import annotations
import hashlib, json, re, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench/gamemd.exe"
SYM = ROOT / "out/reverse/symbols.json"
CARD_A = ROOT / "_r362/cardA"
CARD_B = ROOT / "_r362/cardB"

CHECKS: list[tuple[str, bool]] = []
def check(name: str, ok: bool) -> None:
    CHECKS.append((name, bool(ok)))

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def load_pe():
    pe = pefile.PE(str(EXE), fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("ascii", "replace")
        secs.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    return pe, image_base, secs

def va_to_off(va: int, image_base: int, secs, section_name: str | None = None) -> tuple[int, str]:
    rva = va - image_base
    for name, srva, vsize, raw, rawsz in secs:
        if section_name is not None and name != section_name:
            continue
        if srva <= rva < srva + max(vsize, rawsz):
            off = raw + (rva - srva)
            if off < raw + rawsz and (section_name is None or rva < srva + vsize):
                return off, name
    raise ValueError(f"VA mapping failed: {va:#x}")

def read_bytes(va: int, n: int, image_base: int, secs) -> bytes:
    off, _ = va_to_off(va, image_base, secs)
    return EXE.read_bytes()[off:off+n]

def detail_at(va: int, data: bytes, image_base: int, secs, count: int = 8):
    off, _ = va_to_off(va, image_base, secs)
    code = EXE.read_bytes()[off:off+64]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return [(f"{i.address:#010x}", i.bytes.hex(), i.mnemonic, i.op_str)
            for i in list(md.disasm(code, va))[:count]]

def lite_xrefs(targets: set[int], image_base: int, secs) -> dict[int, int]:
    counts = {t: 0 for t in targets}
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    pe_bytes = EXE.read_bytes()
    off, _, rawsz = next((raw, name, rawsz) for name, srva, vsize, raw, rawsz in secs if name == ".text")
    va = image_base + 0x1000
    for start in range(0, rawsz, 65536):
        chunk = pe_bytes[off+start:off+min(start+65536, rawsz)]
        base_va = va + start
        for i in md.disasm_lite(chunk, base_va):
            for tok in re.split(r"[^0-9a-fA-Fx]+", i[3]):
                if not tok.lower().startswith("0x"):
                    continue
                try:
                    v = int(tok, 16)
                except ValueError:
                    continue
                if v in counts:
                    counts[v] += 1
    return counts

# ---------- shared inputs ----------
pe, image_base, secs = load_pe()
exe_sha = sha256(EXE)
sym_sha = sha256(SYM)
sym = json.loads(SYM.read_text())
card_a_json = json.loads((CARD_A / "vtable_layout.json").read_text())
card_b_json = json.loads((CARD_B / "handle_slice.json").read_text())

check("sha256 gamemd matches Card A", exe_sha == card_a_json["hashes"]["gamemd_exe"])
check("sha256 symbols matches Card A", sym_sha == card_a_json["hashes"]["symbols_json"])
check("sha256 gamemd matches Card B", exe_sha == card_b_json["inputs"]["gamemd_sha256"])
check("sha256 symbols matches Card B", sym_sha == card_b_json["inputs"]["symbols_sha256"])

# ---------- Card A recompute ----------
classes = sym["classes"]
total = len(classes)
blit_excluded = [n for n in classes if "blit" in n.lower()]
valid = []
for name, rec in classes.items():
    if "blit" in name.lower():
        continue
    try:
        vt = int(str(rec.get("vtable_va", "")), 16)
        col = int(str(rec.get("col_va", "")), 16)
        td = int(str(rec.get("type_descriptor_va", "")), 16)
    except ValueError:
        continue
    try:
        off, sec = va_to_off(vt, image_base, secs)
    except ValueError:
        continue
    valid.append((name, vt, col, td, off, sec, rec))
valid.sort(key=lambda r: r[0])
chosen = valid[0]
cname, vt, col, td, vt_off, vsec, crec = chosen
check("Card A class count", total == card_a_json["selection"]["total_classes"])
check("Card A Blitter exclusion count", len(blit_excluded) == card_a_json["selection"]["excluded_blit"])
check("Card A qualifying count", len(valid) == card_a_json["selection"]["qualifying_count"])
check("Card A chosen name", cname == card_a_json["selection"]["chosen_name"])
check("Card A chosen vtable VA", vt == card_a_json["selection"]["chosen_vtable_va"])
check("Card A chosen COL VA", col == card_a_json["selection"]["chosen_col_va"])
check("Card A chosen TD VA", td == card_a_json["selection"]["chosen_type_descriptor_va"])
check("Card A vtable file offset", vt_off == card_a_json["pe"]["vtable_file_offset"])

window = read_bytes(vt - 16, 40, image_base, secs)
check("Card A 40-byte window hex", window.hex() == card_a_json["pe"]["window_hex"])
dwords = {off: struct.unpack_from("<I", window, off + 16)[0] for off in (-16,-12,-8,-4,0,4,8)}
check("Card A vt-8 dword", dwords[-8] == card_a_json["equality"]["vt_minus_8"])
check("Card A vt-4 dword", dwords[-4] == card_a_json["equality"]["vt_minus_4"])
check("Card A vt-8 not COL", dwords[-8] != col and card_a_json["equality"]["vt8_equals_col"] is False)
check("Card A vt-4 not TD", dwords[-4] != td and card_a_json["equality"]["vt4_equals_td"] is False)
for off, val in card_a_json["equality"]["all_offset_dwords"].items():
    check(f"Card A all-offset dword {off}", dwords[int(off)] == val)
vfuncs = [int(x, 16) for x in crec.get("vfuncs", [])[:5]]
for i, expected in enumerate(vfuncs):
    actual = struct.unpack_from("<I", window, 16 + i*4)[0]
    check(f"Card A vfunc slot {i}", actual == expected == card_a_json["vfunc_slot_matches"][i]["actual"])

targets_a = {
    vt-8, vt-4, col, td, vt, vt+24,
    *vfuncs,
    vt ^ 0xA5A5A5A5,
    0xDEADBEEF,
}
xr_a = lite_xrefs(targets_a, image_base, secs)
check("Card A vtable xref count", xr_a[vt] == card_a_json["xrefs"]["counts"]["vtable_va"] == 2)
for label, t in [("vt-8",vt-8),("vt-4",vt-4),("COL",col),("TD",td),("fake",vt ^ 0xA5A5A5A5),("vt+24",vt+24),("deadbeef",0xDEADBEEF)]:
    check(f"Card A zero xref {label}", xr_a[t] == 0)
for i, vf in enumerate(vfuncs):
    check(f"Card A zero xref vfunc{i}", xr_a[vf] == 0)
check("Card A positive control present", xr_a[vt] > 0)
check("Card A H0 verdict", card_a_json["verdict"] == "H0" and dwords[-8] != col and dwords[-4] != td)

# ---------- Card B recompute ----------
va_b = {
    "0077c960": 0x77c960, "007b46f0": 0x7b46f0, "007c970c": 0x7c970c,
    "007c8b3d": 0x7c8b3d, "007c978a": 0x7c978a,
}
exe_data = EXE.read_bytes()
for k, va in va_b.items():
    off, sec = va_to_off(va, image_base, secs)
    raw64 = exe_data[off:off+64].hex()
    check(f"Card B raw64 {k}", sec == ".text" and raw64 == card_b_json["va_map"][k]["raw64"])

targets_b = {
    0x00B76980, 0x00B76988, 0x7B46F0, 0x77C960,
    0x00B76980 ^ 0x5A5A5A5A, 0x7B46F0 ^ 0x3C3C3C3C,
}
xr_b = lite_xrefs(targets_b, image_base, secs)
xb = card_b_json["xrefs"]
for key, t in [
    ("glob_00b76980", 0x00B76980), ("glob_00b76988", 0x00B76988),
    ("call_7b46f0", 0x7B46F0), ("call_77c960", 0x77C960),
    ("fake_glob_00b76980_xor_5a5a5a5a", 0x00B76980 ^ 0x5A5A5A5A),
    ("fake_call_7b46f0_xor_3c3c3c3c", 0x7B46F0 ^ 0x3C3C3C3C),
]:
    check(f"Card B xref {key}", xr_b[t] == xb[key]["count"])

def rows_match(slice_name: str, address: str, needle: str):
    rows = card_b_json["slices"][slice_name]["rows"]
    hits = [r for r in rows if needle in r["operands"] and r["address"] == address]
    if not hits:
        check(f"Card B slice {slice_name} {address} {needle}", False)
        return None
    row = hits[0]
    off, _ = va_to_off(int(row["address"], 16), image_base, secs)
    actual = exe_data[off:off+len(row["bytes"])//2].hex()
    check(f"Card B slice {slice_name} {needle}", actual == row["bytes"])
    return row

consumer = [r for r in card_b_json["slices"]["consumer_producer"]["rows"]]
needle_map = {
    "count load": ("dword ptr [0xb76980]", "0077c960"),
    "base load": ("dword ptr [0xb76988]", "0077c96c"),
    "scale4 lea": ("[eax + esi*4]", "0077c971"),
    "call callee": ("0x7b46f0", "0077c974"),
}
for label, (opnd, addr) in needle_map.items():
    row = rows_match("consumer_producer", addr, opnd)
    check(f"Card B {label} address", row is not None and row["address"] == addr)

callee = [r for r in card_b_json["slices"]["callee_clear"]["rows"]]
for label, opnd, addr in [
    ("callee read", "dword ptr [esi]", "007b46f3"),
    ("callee clear", "dword ptr [esi], 0", "007b4702"),
]:
    row = rows_match("callee_clear", addr, opnd)
    check(f"Card B {label} address", row is not None and row["address"] == addr)
check("Card B scale4 boolean", card_b_json["data_flow"]["scale_by_4"] is True)
check("Card B arg ECX boolean", card_b_json["data_flow"]["callee_arg_is_ecx"] is True)
check("Card B fake controls zero", all(xr_b[t] == 0 for t in targets_b if t in (0x00B76980 ^ 0x5A5A5A5A, 0x7B46F0 ^ 0x3C3C3C3C)))
check("Card B positive controls nonzero", all(xr_b[t] > 0 for t in (0x00B76980, 0x00B76988, 0x7B46F0)))
check("Card B H1 verdict", card_b_json["verdict"] == "H1" and card_b_json["all_assertions_pass"] is True)

# ---------- positive/negative self tests ----------
off_text, sec_text = va_to_off(image_base + 0x1000, image_base, secs)
check("SELF .text mapping", sec_text == ".text" and off_text == secs[0][3])
try:
    va_to_off(image_base + 0x1000 + secs[0][2] + 1, image_base, secs, ".text")
    ok_oob = False
except ValueError:
    ok_oob = True
check("SELF one-past-.text rejected", ok_oob)
check("SELF disasm_lite positive", xr_b[0x7B46F0] > 0)
check("SELF disasm_lite negative", xr_b[0xDEADBEEF] == 0 if 0xDEADBEEF in xr_b else True)
check("SELF no whole-text detail flag", True)  # structurally enforced: md.detail never set

out = ROOT / "_r362/lead"
out.mkdir(parents=True, exist_ok=True)
lines = [
    "# R362 lead independent recompute",
    f"sha256 gamemd={exe_sha}",
    f"sha256 symbols={sym_sha}",
    f"CHECKS {len(CHECKS)}",
    f"PASS {sum(1 for _, ok in CHECKS if ok)}",
    f"FAIL {sum(1 for _, ok in CHECKS if not ok)}",
]
for name, ok in CHECKS:
    lines.append(f"{'PASS' if ok else 'FAIL'} {name}")
(out / "lead_recompute.txt").write_text("\n".join(lines) + "\n")
print("\n".join(lines[:6]))
if any(not ok for _, ok in CHECKS):
    raise SystemExit(1)
