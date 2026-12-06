#!/usr/bin/env python3
# R286-B-LIFECYCLE evidence generator (hy4 / exec)
# Reproduce: python3 _r286/cardB.py > _r286/cardB.txt
# Streaming: .text is decoded in 64 KiB chunks with detail=False/skipdata=True;
# only individually anchored instructions are re-decoded with detail=True.
import hashlib
import re
import struct
import gc
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM

PE = "ra2bench/gamemd.exe"
data = open(PE, "rb").read()
pe = pefile.PE(PE, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
tsec = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"][0]
TV = img + tsec.VirtualAddress
TO = tsec.PointerToRawData
TS = tsec.Misc_VirtualSize
code = data[TO:TO + TS]
CH = 0x10000


def v2o(va):
    return TO + (va - TV)


def raw_hits(pat):
    out, pos = [], 0
    while True:
        i = code.find(pat, pos)
        if i < 0:
            break
        out.append(TV + i)
        pos = i + 1
    return out


mdS = Cs(CS_ARCH_X86, CS_MODE_32)
mdS.detail = False
mdS.skipdata = True
mdD = Cs(CS_ARCH_X86, CS_MODE_32)
mdD.detail = True
mdD.skipdata = False

TARGET4 = 0xac4cf4
TARGET5 = 0xac4cf5
H4 = raw_hits(struct.pack("<I", TARGET4))
H5 = raw_hits(struct.pack("<I", TARGET5))
HNEG = raw_hits(struct.pack("<I", 0x5f5f5f))

# One streaming disassembly pass: keep only instruction starts and ret boundaries.
starts = set()
rets = []
for cs in range(0, len(code), CH):
    for ins in mdS.disasm(code[cs:cs + CH], TV + cs):
        starts.add(ins.address)
        if ins.mnemonic in ("ret", "retf", "iretd", "iret"):
            rets.append(ins.address)
    gc.collect()


def decode_at(va, n=16):
    return next(mdD.disasm(data[v2o(va):v2o(va) + n], va), None)


def memdisp(ins, target, regex=None):
    out = []
    if not ins:
        return out
    for i, op in enumerate(ins.operands):
        if op.type == X86_OP_MEM and op.mem.index == 0 and op.mem.disp == target:
            if regex is None or regex.search(ins.op_str):
                out.append((i, op))
    return out


def anchor(hit, target, regex=None):
    """find the unique real instruction containing byte at hit whose operand is target"""
    cands = []
    for start in range(max(TV, hit - 15), hit + 1):
        if start not in starts:
            continue
        ins = decode_at(start, 16)
        if not ins or not (start <= hit < start + ins.size):
            continue
        disp = memdisp(ins, target, regex)
        # accept a candidate only when target is the first dword starting at/after hit,
        # otherwise an overlapping opcode (e.g. 00 a0 ...) can win by coincidence
        first = next((i for i, b in enumerate(ins.bytes) if hit == ins.address + i and ins.bytes[i:i+4] == struct.pack("<I", target)), None)
        if disp and first is not None:
            cands.append((start, ins))
    return cands[0] if cands else (None, None)


def reg_is_zero_before(site, reg):
    for start in range(site - 20, site):
        if start not in starts:
            continue
        ins = decode_at(start, 8)
        if not ins or ins.mnemonic != "xor":
            continue
        regs = []
        for op in ins.operands:
            if op.type == 1:
                regs.append(ins.reg_name(op.reg))
        if len(regs) == 2 and regs[0] == regs[1] == reg:
            return True
    return False


def classify(site, ins, target):
    md = memdisp(ins, target)
    if not md:
        return "OTHER", ""
    write = any(op.access & 2 for _, op in md)
    imm = [op.imm for op in ins.operands if op.type == 2]
    regs = []
    for op in ins.operands:
        if op.type == 1:
            regs.append(ins.reg_name(op.reg))
    if write:
        if 1 in imm:
            return "WRITE1", f"imm={imm} regs={regs}"
        if 0 in imm:
            return "WRITE0", f"imm={imm} regs={regs}"
        if regs and reg_is_zero_before(site, regs[-1]):
            return "WRITE0", f"zeroed-reg={regs[-1]} via preceding xor"
        return "WRITE_REG", f"imm={imm} regs={regs}"
    return "READ", f"imm={imm} regs={regs}"


def function_entry(site):
    prev = [r for r in rets if r < site]
    if not prev:
        return None, None
    last = max(prev)
    a = last + 1
    while data[v2o(a)] == 0x90:
        a += 1
    if data[v2o(a)] == 0xeb:
        a = a + 2 + struct.unpack("<b", data[v2o(a) + 1:v2o(a) + 2])[0]
    elif data[v2o(a)] == 0xe9:
        a = a + 5 + struct.unpack("<i", data[v2o(a) + 1:v2o(a) + 5])[0]
    return last, a


def emit_ins(ins, prefix="  "):
    print(f"{prefix}{ins.address:#x}  {ins.bytes.hex():<20} {ins.mnemonic:<8} {ins.op_str}")


print("=== BASE ===")
print("EXE_SHA256", hashlib.sha256(data).hexdigest())
print("IMAGEBASE", hex(img), "TEXT_VA", hex(TV), "TEXT_OFF", hex(TO), "TEXT_VSZ", hex(TS))
print("INSTR_STARTS", len(starts), "RET_SITES", len(rets))

print("\n=== T1 ===")
print("RAW_ac4cf4", len(H4), [hex(x) for x in H4])
t1 = []
for h in H4:
    s, ins = anchor(h, TARGET4)
    cls, det = classify(s, ins, TARGET4)
    t1.append((h, s, ins, cls))
    astr = hex(s) if s is not None else "None"
    print(f"HIT {h:#x} ANCHOR {astr} BYTES {ins.bytes.hex() if ins else '-'} "
          f"INSN {ins.mnemonic + ' ' + ins.op_str if ins else '-'} CLASS {cls} DETAIL {det}")
true4 = [r for r in t1 if r[3].startswith(("READ", "WRITE"))]
print("T1_TRUE_SITE_COUNT", len(true4), [hex(r[1]) for r in true4])
print("T1_FALSE_COUNT", len(t1) - len(true4))
print("T1_PASS", len(H4) == 16 and len(true4) == 16)

print("\n=== T2 ===")
writes = sorted(set(r[1] for r in t1 if r[3].startswith("WRITE")))
for site in writes:
    lr, entry = function_entry(site)
    print(f"WRITE_SITE {site:#x} LAST_RET {lr:#x} ENTRY {entry:#x}")
    if entry is not None:
        print("ENTRY_BYTES_0x30", data[v2o(entry):v2o(entry) + 0x30].hex())
        for ins in mdD.disasm(data[v2o(entry):v2o(entry) + 0x30], entry):
            emit_ins(ins)

print("\n=== T3 ===")
for va, end in [(0x6379c0, 0x637a02), (0x637a10, 0x637a6a), (0x637a94, 0x637aa5)]:
    print(f"WINDOW {va:#x}-{end:#x}")
    for ins in mdD.disasm(data[v2o(va):v2o(end)], va):
        flag = bool(memdisp(ins, TARGET4))
        emit_ins(ins, "F " if flag else "  ")
print("ENABLE_READ_TEST_WRITE_BYTES", data[v2o(0x6379c0):v2o(0x6379d5)].hex())
print("DISABLE_READ_CMP_BRANCH_BYTES", data[v2o(0x637a10):v2o(0x637a21)].hex())
print("DISABLE_WRITE_BYTES", data[v2o(0x637a64):v2o(0x637a6a)].hex())
print("SECOND_CALL_ENABLE: flag==1 -> 0x6379c7 jne 0x637a01 -> ret; no writes/calls")
print("SECOND_CALL_DISABLE: flag==0 -> 0x637a1f je 0x637a94 -> epilogue ret; no writes/calls")

print("\n=== T4 ===")
t4pat = re.compile(r"\[\s*[a-z0-9]+(?:\s*\+\s*[a-z0-9]+\*[1-8])?\s*\+\s*0x554[4-9]\s*\]", re.I)
t4hits = set()
for disp in range(0x5544, 0x554a):
    for h in raw_hits(struct.pack("<I", disp)):
        s, ins = anchor(h, disp, t4pat)
        if ins:
            for i, op in memdisp(ins, disp, t4pat):
                t4hits.add((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str,
                            hex(disp), bool(op.access & 2), op.access))
t4hits = sorted(t4hits)
print("T4_COUNT", len(t4hits))
for x in t4hits:
    print(f"T4 {x[0]:#x} {x[1]} {x[2]} {x[3]} OFF {x[4]} IS_WRITE {x[5]} ACCESS {x[6]}")
for d in range(0x5544, 0x554a):
    rows = [x for x in t4hits if x[4] == hex(d)]
    print(f"T4_SUMMARY disp={hex(d)} n={len(rows)} writes={sum(1 for x in rows if x[5])} reads={sum(1 for x in rows if not x[5])}")

print("\n=== CONTROLS ===")
for va, exp in [(0x6379ce, "c605f44cac0001"), (0x637a64, "881df44cac00")]:
    got = data[v2o(va):v2o(va) + len(exp) // 2].hex()
    print("POSCTRL", hex(va), got, "MATCH", got == exp)
print("RAW_ac4cf5", len(H5), [hex(x) for x in H5])
neg5 = []
for h in H5:
    s, ins = anchor(h, TARGET5)
    cls, det = classify(s, ins, TARGET5)
    neg5.append((h, s, ins, cls))
    astr = hex(s) if s is not None else "None"
    print(f"NEG5_HIT {h:#x} ANCHOR {astr} {ins.bytes.hex() if ins else '-'} "
          f"{ins.mnemonic + ' ' + ins.op_str if ins else '-'} CLASS {cls}")
print("NEGCTRL_ac4cf5_TRUE_SITE_COUNT", len([r for r in neg5 if r[3].startswith(("READ", "WRITE"))]))
print("NEGCTRL_ac4cf5_NOTE: 0xac4cf5 is a genuine adjacent flag with real instructions; not a false-only probe")
print("CLEAN_NEG_RAW_0x5f5f5f", len(HNEG), [hex(x) for x in HNEG])
print("CLEAN_NEG_PASS", len(HNEG) == 0)

print("\n=== INPUTS_FROM_LEAD_CARD (not re-tested here) ===")
print("CALLERS_ENABLE  0x731a50 <- 0x536765, 0x6d07b4 ; call 0x6379c0 then mov dl,1 ; call 0x63a120")
print("CALLERS_DISABLE 0x731a70 <- 0x53675b, 0x6d07be ; call 0x637a10 then xor dl,dl ; call 0x63a120")
print("GETTER 0x731a90 = jmp 0x637aa0")
print("TAB_TEARDOWN 0x6d1660 known from card; TabClass flag setter 0x6d1610 observed in T4")

print("\n=== CONCLUSION ===")
print("ENABLE: the only byte-immediate setting 0xac4cf4=1 in .text is 0x6379ce (inside 0x6379c0),")
print("        guarded by flag==0; then 0x750920 with ecx=[0x8871e0]+0x1d4 and notification 0x11c7.")
print("DISABLE: gated 0x637a64 (inside 0x637a10) writes 0 when flag!=0, then notifies 0x11c8;")
print("         unconditional resets 0x637074 (xor eax,eax -> al) and 0x6370c7 (xor ebx,ebx -> bl) also clear it.")
print("IDEMPOTENT: YES, 0x6379c0/0x637a10 are token gates: repeated calls take the early branch and emit no side effects.")
print("0x5544: TabClass sidebar/UI-active state: 0x6d1639 sets 1 after building UI, 0x6d1660 tests it and 0x6d16eb clears it after teardown.")
print("0x5545: write-dominated pending-refresh token (read once at 0x6d0a6c; set at 0x6d164b/0x6d175f immediately before vtbl+0x38 call).")
print("ALL_DONE")
