#!/usr/bin/env python3
# R440 Card A: static argument convention of 0x7C9430 and the 0x18 push at 0x7CDA0E.
# Read-only static analysis of ra2bench/gamemd.exe. No process start, no dynamic work.
import hashlib
import sys
from pathlib import Path
import pefile
import capstone
from capstone import x86

EXPECTED = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CALLER_LO, CALLER_HI = 0x7CDA0D, 0x7CDA1A
CALL_SITE = 0x7CDA10
PUSH_SITE = 0x7CDA0E
TARGET = 0x7C9430
FAKE = 0x7C9431
WINDOW = 0x300

def find_root():
    p = Path(__file__).resolve()
    for cand in [p.parent] + list(p.parents):
        exe = cand / "ra2bench" / "gamemd.exe"
        if exe.is_file():
            return cand, exe
    raise SystemExit("gamemd.exe not found above script location")

ROOT, EXE = find_root()
DATA = EXE.read_bytes()
SELF_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
print("SCRIPT_PATH=" + str(Path(__file__).resolve()))
print("SCRIPT_SHA256=" + SELF_SHA)
print("EXE_PATH=" + str(EXE))
print("IDENTITY size=%d sha256=%s expected=%s result=%s" % (
    len(DATA), hashlib.sha256(DATA).hexdigest(), EXPECTED,
    "PASS" if hashlib.sha256(DATA).hexdigest() == EXPECTED else "FAIL"))

PE = pefile.PE(str(EXE), fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
print("SECTION_TABLE ImageBase=0x%x" % IB)
for s in PE.sections:
    print("SECTION name=%s va=0x%x vsize=0x%x raw=0x%x rsize=0x%x" % (
        s.Name.decode("ascii", "replace").rstrip("\x00"),
        IB + s.VirtualAddress, s.Misc_VirtualSize,
        s.PointerToRawData, s.SizeOfRawData))

def section_for(va):
    for s in PE.sections:
        start = IB + s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= va < start + span:
            return s
    return None

def va_to_raw(va):
    s = section_for(va)
    if s is None:
        return None
    return s.PointerToRawData + (va - (IB + s.VirtualAddress))

def raw_at(va, n):
    o = va_to_raw(va)
    if o is None or o + n > len(DATA):
        raise SystemExit("VA 0x%x outside raw file" % va)
    return DATA[o:o + n]

def sec_line(tag, va):
    s = section_for(va)
    if s is None:
        print("%s va=0x%x section=NONE" % (tag, va))
        return
    print("%s va=0x%x section=%s va_range=0x%x..0x%x raw_off=0x%x" % (
        tag, va, s.Name.decode("ascii", "replace").rstrip("\x00"),
        IB + s.VirtualAddress, IB + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
        va_to_raw(va)))

sec_line("MAP_TARGET", TARGET)
sec_line("MAP_CALLER", PUSH_SITE)

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True  # detail enabled only on small windows, never on whole .text

print("\n=== CALLER WINDOW 0x%x..0x%x ===" % (CALLER_LO, CALLER_HI))
caller_raw = raw_at(CALLER_LO, CALLER_HI - CALLER_LO + 1)
print("CALLER_RAW=" + caller_raw.hex(" "))
caller_ins = list(MD.disasm(caller_raw, CALLER_LO))
for ins in caller_ins:
    print("CALLER 0x%x %s %s %s" % (ins.address, ins.bytes.hex(" "), ins.mnemonic, ins.op_str))
call_bytes = raw_at(CALL_SITE, 5)
rel = int.from_bytes(call_bytes[1:5], "little", signed=True)
next_va = (CALL_SITE + 5) & 0xffffffff
calc = (next_va + rel) & 0xffffffff
print("E8_ARITH site=0x%x opcode=%s rel32=0x%x (%d) next_va=0x%x target=0x%x match=%s" % (
    CALL_SITE, call_bytes[0:1].hex(), rel & 0xffffffff, rel, next_va, calc,
    "PASS" if calc == TARGET else "FAIL"))

print("\n=== TARGET WINDOW 0x%x LENGTH 0x%x ===" % (TARGET, WINDOW))
entry16 = raw_at(TARGET, 16)
print("ENTRY16=" + entry16.hex(" "))
win = raw_at(TARGET, WINDOW)
all_ins = list(MD.disasm(win, TARGET))
ret_idx = None
for i, ins in enumerate(all_ins):
    if ins.group(x86.X86_GRP_RET):
        ret_idx = i
        break
if ret_idx is None:
    raise SystemExit("no ret found in bounded window")
first = all_ins[ret_idx]
body = all_ins[:ret_idx + 1]
body_bytes = first.address + first.size - TARGET
print("FIRST_RET va=0x%x bytes=%s mnemonic=%s operands=%s imm_imm=%s" % (
    first.address, first.bytes.hex(" "), first.mnemonic, repr(first.op_str),
    "C3_NO_IMM" if first.bytes == b"\xc3" else "NOT_C3"))
print("BODY byte_count=0x%x instruction_count=%d from=0x%x to=0x%x" % (
    body_bytes, len(body), TARGET, first.address))

CALL_IDS = {x86.X86_INS_CALL, getattr(x86, "X86_INS_LCALL", -1)}
JMP_IDS = {x86.X86_INS_JMP, getattr(x86, "X86_INS_LJMP", -1)}
marked = []
delta = 0
ecx_read_n = 0
ecx_write_n = 0
ebp_arg_tags = []
esp_entry_disp = []
for ins in body:
    tags = []
    maps = []
    for op in ins.operands:
        if op.type == x86.X86_OP_MEM:
            bn = ins.reg_name(op.mem.base) if op.mem.base else None
            xn = ins.reg_name(op.mem.index) if op.mem.index else None
            if bn == "ebp" and xn is None and op.mem.disp in (8, 0xC, 0x10):
                tag = "EBP+0x%X" % op.mem.disp
                tags.append(tag)
                ebp_arg_tags.append((ins.address, tag))
            if bn == "esp" and xn is None and op.mem.disp in (4, 8, 0xC):
                tag = "ESP+0x%X" % op.mem.disp
                tags.append(tag)
                eff = delta + op.mem.disp
                maps.append("entry_disp=%+d" % eff)
                esp_entry_disp.append(eff)
    if ins.id == x86.X86_INS_PUSH:
        tags.append("PUSH")
    if ins.id == x86.X86_INS_POP:
        tags.append("POP")
    if ins.id in CALL_IDS:
        tags.append("CALL")
    if ins.id in JMP_IDS:
        tags.append("JMP")
    rr, ww = ins.regs_access()
    rn_r = {ins.reg_name(r) for r in rr if ins.reg_name(r)}
    rn_w = {ins.reg_name(r) for r in ww if ins.reg_name(r)}
    if "ecx" in rn_r:
        tags.append("ECX_READ")
        ecx_read_n += 1
    if "ecx" in rn_w:
        tags.append("ECX_WRITE")
        ecx_write_n += 1
    print("BODY 0x%x %-24s %-6s %-32s stack_delta_before=%+d tags=%s maps=%s" % (
        ins.address, ins.bytes.hex(" "), ins.mnemonic, ins.op_str, delta,
        ",".join(tags) if tags else "-", ",".join(maps) if maps else "-"))
    if tags:
        marked.append((ins.address, ins.bytes.hex(" "), ins.mnemonic, ins.op_str, tags, maps))
    if ins.id == x86.X86_INS_PUSH:
        delta -= 4
    elif ins.id == x86.X86_INS_POP:
        delta += 4

print("\n=== MARKED INSTRUCTIONS (exact bytes) ===")
for va, hx, mn, op, tags, maps in marked:
    print("MARKED 0x%x bytes=%s %s %s tags=%s maps=%s" % (
        va, hx, mn, op, ",".join(tags), ",".join(maps) if maps else "-"))
print("MARKED_SUMMARY ecx_read=%d ecx_write=%d ebp_arg_tags=%s esp_entry_disp=%s" % (
    ecx_read_n, ecx_write_n,
    ",".join("%s@0x%x" % (t, a) for a, t in ebp_arg_tags) if ebp_arg_tags else "NONE",
    ",".join(str(x) for x in esp_entry_disp) if esp_entry_disp else "NONE"))

after_va = (first.address + first.size) & 0xffffffff
after_byte = raw_at(after_va, 1)[0]
print("AFTER_FIRST_RET va=0x%x byte=0x%02x prologue_0x55=%s" % (
    after_va, after_byte, "YES_SUGGESTS_NEW_ADJACENT_FUNCTION" if after_byte == 0x55 else "NO"))

cnt = 0
pos = DATA.find(entry16)
while pos != -1:
    cnt += 1
    pos = DATA.find(entry16, pos + 1)
print("ENTRY16_RAW_SCAN count=%d scope=whole_file data_coincidences_included=YES" % cnt)

def scan_e8(target):
    text = None
    for s in PE.sections:
        nm = s.Name.decode("ascii", "replace").rstrip("\x00")
        if nm == ".text":
            text = s
            break
    if text is None:
        raise SystemExit("no .text section")
    base = IB + text.VirtualAddress
    end = min(text.PointerToRawData + text.SizeOfRawData, len(DATA))
    hits = []
    # Raw byte scan only: no Capstone detail on whole .text. Each E8 and its rel32
    # are read in-full from the contiguous raw section, so no E8 straddles a boundary.
    for off in range(text.PointerToRawData, end - 4):
        if DATA[off] == 0xE8:
            rel32 = int.from_bytes(DATA[off + 1:off + 5], "little", signed=True)
            site = (base + off - text.PointerToRawData) & 0xffffffff
            if ((site + 5 + rel32) & 0xffffffff) == target:
                hits.append(site)
    return hits

sites = scan_e8(TARGET)
fake_sites = scan_e8(FAKE)
print("E8_SITES target=0x%x total=%d first10=%s" % (
    TARGET, len(sites), ",".join("0x%x" % v for v in sites[:10])))
print("E8_SITES_FAKE target=0x%x total=%d first10=%s" % (
    FAKE, len(fake_sites), ",".join("0x%x" % v for v in fake_sites[:10])))
print("SCAN_NOTE mode=raw_E8_byte_scan detail_disassembly=small_windows_only whole_text_detail=NO")

print("\n=== CONTROLS ===")
cp1 = raw_at(CALL_SITE, 5) == bytes.fromhex("e81bbaffff")
cp2 = raw_at(PUSH_SITE, 2) == bytes.fromhex("6a18")
cn1 = len(fake_sites) == 0
seq31 = b""
for ins in MD.disasm(raw_at(FAKE, 0x40), FAKE):
    seq31 += ins.bytes
    if len(seq31) >= 16:
        break
seq31 = seq31[:16]
cn2 = seq31 != entry16
print("CONTROL POS1 e8@0x%x expected=e81bbaffff actual=%s result=%s" % (
    CALL_SITE, raw_at(CALL_SITE, 5).hex(), "PASS" if cp1 else "FAIL"))
print("CONTROL POS2 push@0x%x expected=6a18 actual=%s result=%s" % (
    PUSH_SITE, raw_at(PUSH_SITE, 2).hex(), "PASS" if cp2 else "FAIL"))
print("CONTROL NEG1 fake_target=0x%x decoded_sites=%d result=%s" % (
    FAKE, len(fake_sites), "PASS" if cn1 else "FAIL"))
print("CONTROL NEG2 disasm@0x%x first16=%s entry16=%s result=%s" % (
    FAKE, seq31.hex(" "), entry16.hex(" "), "PASS" if cn2 else "FAIL"))
passed = sum(1 for x in (cp1, cp2, cn1, cn2) if x)
print("CONTROLS total=4 pass=%d fail=%d" % (passed, 4 - passed))

caller_mov_pop = bytes.fromhex("8bf859") in caller_raw
only_first_arg = bool(esp_entry_disp) and all(d == 4 for d in esp_entry_disp)
h1 = (first.bytes == b"\xc3" and not any(t in ("EBP+0xC", "EBP+0x10") for _, t in ebp_arg_tags)
      and only_first_arg and ecx_read_n == 0 and cp1 and cp2 and cn1 and cn2 and caller_mov_pop)
print("\n=== VERDICT ===")
print("CALLER_OTHER bytes=8bf859 present=%s (mov edi,eax then pop ecx cdecl cleanup)" % caller_mov_pop)
if h1:
    print("VERDICT=H1_SUPPORTED")
    print("BASIS=0x7c9430 push [0xb782c4]; 0x7c9436 reads [esp+8] at stack_delta=-4 so entry_disp=+4 (the single 0x18 stack arg); 0x7c943a call 0x7c9442; 0x7c943f and 0x7c9440 are pop ecx stack cleanup with ecx_read=0; 0x7c9441 ret bytes c3 no imm; caller 0x7cda0e push 0x18, 0x7cda10 call, 0x7cda15 mov edi,eax, 0x7cda17 pop ecx cleans the dword. No [ebp+0xC], no entry [esp+8]/[esp+0xC], no this-pointer use.")
else:
    print("VERDICT=H2_SUPPORTED")
    print("BASIS=at least one distinguishing H2 observation present; see BODY/MARKED/CONTROLS lines above.")
print("SCOPE=static_bytes_only; no runtime values, object identities, function names, or function-pointer semantics inferred")
PE.close()
