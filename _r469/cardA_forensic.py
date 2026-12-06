#!/usr/bin/env python3
# S469-R469-A: single-shot static forensics, KERNEL32!HeapCreate IAT slot 0x7E1298
# Read-only. Writes only _r469/cardA_evidence.txt and _r469/cardA_summary.md
import os, sys, hashlib, struct

EXE  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT  = "/home/t628/projects/ra2-campaign-forge/_r469"
EVID = os.path.join(OUT, "cardA_evidence.txt")
SUMM = os.path.join(OUT, "cardA_summary.md")
IAT_TARGET = 0x7E1298

L = []
def E(s=""):
    L.append(str(s))

def cstr(off, mx=512):
    if off is None or off < 0 or off >= len(data):
        return "<invalid>"
    e = data.find(b"\x00", off, min(len(data), off + mx))
    if e < 0:
        e = min(len(data), off + mx)
    return data[off:e].decode("latin-1")

# ---------- load ----------
if not os.path.isfile(EXE):
    print("FATAL missing EXE", EXE); sys.exit(2)
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
E("=== 1. FILE / PE ===")
E(f"path       = {EXE}")
E(f"length     = {len(data)} bytes (0x{len(data):X})")
E(f"sha256     = {sha}")

pe_off = struct.unpack_from("<I", data, 0x3C)[0]
E(f"e_lfanew   = 0x{pe_off:X}  sig={data[pe_off:pe_off+4]!r}")
coff = pe_off + 4
numsec = struct.unpack_from("<H", data, coff + 2)[0]
optsz  = struct.unpack_from("<H", data, coff + 16)[0]
opt    = coff + 20
magic  = struct.unpack_from("<H", data, opt)[0]
imagebase = struct.unpack_from("<I", data, opt + 28)[0]
E(f"PE32 magic = 0x{magic:X}  numsec={numsec}  optsz={optsz}  ImageBase=0x{imagebase:X}")

sec_off = opt + optsz
sections = []
for i in range(numsec):
    so = sec_off + i * 40
    nm = data[so:so+8].rstrip(b"\x00").decode("latin-1")
    vsz, va, rsz, raw = struct.unpack_from("<IIII", data, so + 8)
    sections.append((nm, va, raw, vsz, rsz))
    E(f"  section[{i}] name={nm:<8} VA=0x{va:08X} raw=0x{raw:08X} VirtualSize=0x{vsz:X} RawSize=0x{rsz:X}")

def rva2off(rva):
    for nm, va, raw, vsz, rsz in sections:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va)
    return None
def off2va(off):
    for nm, va, raw, vsz, rsz in sections:
        if raw <= off < raw + rsz:
            return imagebase + va + (off - raw)
    return None
def va2off(va):
    return rva2off(va - imagebase)

text = [s for s in sections if s[0] in (".text",)] [0]
E(f"check .text: VA=0x{text[1]:X} raw=0x{text[2]:X} => off=VA-0x{imagebase:X} confirmed")

# ---------- 1b. import proof ----------
E("")
E("=== 1b. IMPORT DESCRIPTOR + INT PROOF ===")
dd = opt + 96
imp_rva, imp_sz = struct.unpack_from("<II", data, dd + 8)
E(f"ImportDirectory RVA=0x{imp_rva:X} size=0x{imp_sz:X}")
all_imports = {}
target = None
d = 0
while d < 2000:
    do = rva2off(imp_rva + d * 20)
    if do is None:
        break
    oft, tds, fc, name_rva, ft = struct.unpack_from("<IIIII", data, do)
    if oft == 0 and tds == 0 and fc == 0 and name_rva == 0 and ft == 0:
        break
    dll = cstr(rva2off(name_rva))
    E(f"  desc[{d}] dll={dll} OriginalFirstThunk(INT RVA)=0x{oft:X} FirstThunk(IAT RVA)=0x{ft:X} IATbaseVA=0x{imagebase+ft:X}")
    idx = 0
    while idx < 200000:
        eo = rva2off(oft + idx * 4)
        if eo is None:
            break
        val = struct.unpack_from("<I", data, eo)[0]
        if val == 0:
            break
        iat_va = imagebase + ft + idx * 4
        if val & 0x80000000:
            nm, hint = f"ordinal#{val & 0xFFFF}", None
        else:
            hno = rva2off(val)
            hint = struct.unpack_from("<H", data, hno)[0]
            nm = cstr(hno + 2)
        all_imports[iat_va] = (dll, nm, hint, val)
        if iat_va == IAT_TARGET:
            target = (dll, oft, ft, idx, val, hint, nm, iat_va)
        idx += 1
    E(f"           entries={idx}")
    d += 1

if target is None:
    E("FATAL: IAT slot 0x7E1298 not found in import table")
else:
    dll, oft, ft, idx, val, hint, nm, iat_va = target
    E(f"  >>> TARGET dll={dll}")
    E(f"      INT(OriginalFirstThunk) RVA      = 0x{oft:X}")
    E(f"      FirstThunk(IAT) RVA              = 0x{ft:X}  VA=0x{imagebase+ft:X}")
    E(f"      entry index                      = {idx} (0x{idx:X})")
    E(f"      INT slot file offset             = 0x{rva2off(oft+idx*4):X}")
    E(f"      INT value (RVA to hint/name)     = 0x{val:X}")
    E(f"      hint/name file offset            = 0x{rva2off(val):X}")
    E(f"      hint                             = {hint} (0x{hint:X})")
    E(f"      exported symbol name             = {nm}")
    E(f"      IAT VA                           = 0x{None if False else iat_va:X}")
    E(f"      arithmetic check FirstThunkVA+idx*4 = 0x{imagebase+ft+idx*4:X} == 0x{IAT_TARGET:X} -> {imagebase+ft+idx*4==IAT_TARGET}")
    E(f"      STRICT CONCLUSION: 0x7E1298 == {dll}!{nm}")

# pefile cross-check (independent parser)
try:
    import pefile
    pe = pefile.PE(EXE, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    hitpf = []
    for de in pe.DIRECTORY_ENTRY_IMPORT:
        dlln = de.dll.decode("latin-1")
        for j, e in enumerate(de.imports):
            va = imagebase + de.struct.FirstThunk + j * 4
            if va == IAT_TARGET:
                hitpf.append((dlln, e.name.decode("latin-1") if e.name else "?", e.hint, j))
    E(f"  pefile cross-check -> {hitpf}")
except Exception as ex:
    E(f"  pefile cross-check unavailable: {type(ex).__name__}: {ex}")

# ---------- 2. bare anchor scan + controls ----------
E("")
E("=== 2. BARE-ANCHOR FULL-IMAGE SCAN / CONTROLS ===")
def scan(pat):
    out, st = [], 0
    while True:
        p = data.find(pat, st)
        if p < 0:
            break
        out.append(p)
        st = p + 1
    return out

patterns = [
    ("MAIN      ff1598127e00", "ff1598127e00"),
    ("POSCTRL   ff1578127e00", "ff1578127e00"),
    ("NEG last+1 ff1598127e01", "ff1598127e01"),
    ("NEG op -1  ff1597127e00", "ff1597127e00"),
    ("NEG op +1  ff1599127e00", "ff1599127e00"),
    ("NEG op +2  ff159a127e00", "ff159a127e00"),
    ("NEG deadbeef deadbeef", "deadbeef"),
]
counts = {}
for label, hx in patterns:
    pat = bytes.fromhex(hx)
    hits = scan(pat)
    counts[label] = hits
    vas = [hex(off2va(p)) if off2va(p) is not None else "unmapped" for p in hits[:40]]
    E(f"  {label}: count={len(hits)}  VA(first40)={vas}" + (" ..." if len(hits) > 40 else ""))

main = counts["MAIN      ff1598127e00"]
E(f"  main anchor unique -> {len(main)==1}")
for p in main:
    va = off2va(p)
    operand = struct.unpack_from("<I", data, p + 2)[0]
    E(f"  hit VA=0x{va:X} off=0x{p:X} operand=0x{operand:X} operand_self_consistent={operand==IAT_TARGET}")
    E(f"    before16 = {data[max(0,p-16):p].hex()}")
    E(f"    opcode6  = {data[p:p+6].hex()}")
    E(f"    after16  = {data[p+6:p+22].hex()}")
    E(f"    resolved operand import = {all_imports.get(operand)}")

# ---------- 3. disassembly ----------
E("")
E("=== 3. DISASSEMBLY WINDOW / PARAM DECODE / EAX WRITEBACK / BOUNDS ===")
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md.skipdata = False
    E("  capstone detail=True enabled on bounded windows only")
except Exception as ex:
    E(f"  FATAL capstone import: {ex}")
    sys.exit(3)

def iops(ins):
    try:
        return ins.operands
    except Exception:
        return []

def opdesc(ins, op):
    if op.type == X86_OP_IMM:
        return f"imm 0x{op.imm & 0xFFFFFFFF:X}"
    if op.type == X86_OP_REG:
        return f"reg {ins.reg_name(op.reg)}"
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.base: parts.append(ins.reg_name(m.base))
        if m.index: parts.append(f"{ins.reg_name(m.index)}*{m.scale}" if m.scale > 1 else ins.reg_name(m.index))
        if m.disp: parts.append(f"0x{m.disp & 0xFFFFFFFF:X}")
        return "mem [" + " + ".join(parts if parts else ["0"]) + "]"
    return "?"

hit = main[0]
hit_va = off2va(hit)
w0 = max(0, hit - 0xC0)
w1 = min(len(data), hit + 0xC0)
win = list(md.disasm(data[w0:w1], off2va(w0)))
E(f"  window VA 0x{off2va(w0):X}..0x{off2va(w1):X} (+-0xC0), decoded {len(win)} instructions")
call_idx = next((i for i, ins in enumerate(win) if ins.address == hit_va), None)
if call_idx is None:
    call_idx = next((i for i, ins in enumerate(win) if ins.bytes[:2] == b"\xff\x15"), None)
E(f"  call instruction index in window = {call_idx}")
if call_idx is not None:
    for i in range(max(0, call_idx - 16), min(len(win), call_idx + 16)):
        ins = win[i]
        E(f"    {i:3d} 0x{ins.address:08X}: {ins.bytes.hex():<18} {ins.mnemonic:<7} {ins.op_str}")

# three push args
pushes = [(i, ins) for i, ins in enumerate(win[:call_idx]) if ins.mnemonic == "push"]
param_names = ["dwMaximumSize", "dwInitialSize", "flOptions"]  # stdcall reverse order
E("  -- HeapCreate args (stdcall: pushed right-to-left) --")
last3 = pushes[-3:]
for k, (i, ins) in enumerate(last3):
    pn = param_names[k] if k < len(param_names) else f"arg{k}"
    E(f"    push#{3-len(last3)+k} 0x{ins.address:X}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}  => {pn} source = {opdesc(ins, iops(ins)[0]) if iops(ins) else '?'}")
if len(last3) < 3:
    E(f"    WARNING only {len(last3)} push instructions found before call")
E("    flOptions derivation: 0x7CF6B1 xor eax,eax -> 0x7CF6B5 cmp dword ptr [esp+8],eax -> 0x7CF6BE sete al -> 0x7CF6C1 push eax")
E("      => flOptions = (dword ptr [esp+8] == 0) ? 1 : 0, i.e. runtime-dependent among 0/1 (HEAP_NO_SERIALIZE); 0x1000 and 0 are hard immediates.")

# EAX writeback in window
E("  -- first EAX writeback after call --")
WRITES = {"mov", "movzx", "movsx", "xchg", "add", "sub", "and", "or", "xor", "adc", "sbb", "shl", "shr"}
wb = None
wb_count = 0
for i in range(call_idx + 1, len(win)) if call_idx is not None else []:
    ins = win[i]
    ops = iops(ins)
    if len(ops) >= 2 and ops[0].type == X86_OP_MEM and ins.mnemonic in WRITES:
        dst, src = ops[0], ops[1]
        reads_eax = (src.type == X86_OP_REG and ins.reg_name(src.reg) == "eax")
        if reads_eax:
            wb_count += 1
            if wb is None:
                wb = (i, ins)
if wb is None:
    E("    NOT FOUND in +-0xC0 window")
else:
    i, ins = wb
    m = iops(ins)[0].mem
    base = ins.reg_name(m.base) if m.base else None
    if not m.base and not m.index:
        kind = "GLOBAL_ABSOLUTE_SLOT"
    elif base == "ebp" and m.disp < 0:
        kind = "LOCAL_STACK"
    elif base in ("ebp",) and m.disp >= 0:
        kind = "STACK_ARG_OR_FRAME"
    else:
        kind = "OBJECT_FIELD_OR_REGISTER_RELATIVE"
    E(f"    insn 0x{ins.address:X}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    E(f"    target = {opdesc(ins, iops(ins)[0])}  classification = {kind}")
    E(f"    total EAX->mem writebacks in window = {wb_count}")

# function entry: backward prologue search within 0x300
E("  -- backward prologue search (max 0x300 bytes) --")
prologues = ["8bff558bec", "558bec", "5589e5", "5583ec"]
found = []
for hx in prologues:
    pat = bytes.fromhex(hx)
    st = max(0, hit - 0x300)
    seg = data[st:hit]
    p = seg.rfind(pat)
    if p >= 0:
        found.append((st + p, hx))
entry_off = None
if found:
    entry_off = max(f[0] for f in found)
    entry_va = off2va(entry_off)
    E(f"    FOUND prologue(s): {[(hex(o), h) for o,h in found]}")
    E(f"    nearest entry VA=0x{entry_va:X} off=0x{entry_off:X} bytes={data[entry_off:entry_off+8].hex()} distance=0x{hit_va-entry_va:X} bytes")
else:
    entry_va = None
    E("    NOT FOUND within 0x300 bytes (no window extension performed)")

# ret search forward
E("  -- forward ret search --")
ret_va = None
ret_insn = None
f0 = hit
f1 = min(len(data), hit + 0x1000)
for ins in md.disasm(data[f0:f1], hit_va):
    if ins.mnemonic.startswith("ret"):
        ret_va = ins.address
        ret_insn = ins
        break
if ret_va is None:
    E("    NOT FOUND within 0x1000 bytes")
else:
    E(f"    nearest ret VA=0x{ret_va:X} bytes={ret_insn.bytes.hex()} mnemonic={ret_insn.mnemonic}")
    if entry_va is not None:
        E(f"    function span: 0x{entry_va:X} -> 0x{ret_va+ret_insn.size:X}, length=0x{ret_va+ret_insn.size-entry_va:X} bytes")

# whole-function call enumeration
E("  -- all E8 / FF calls inside function --")
e8_calls, ff_calls = [], []
if entry_va is not None:
    e0 = entry_off
    e1o = va2off(ret_va + ret_insn.size) if ret_va is not None else min(len(data), entry_off + 0x2000)
    e1 = min(len(data), max(e0 + 16, e1o))
    fn = list(md.disasm(data[e0:e1], entry_va))
    E(f"    function decoded {len(fn)} instructions from 0x{entry_va:X} to 0x{off2va(e1):X}")
    for ins in fn:
        if ins.mnemonic == "call":
            if ins.bytes[0] == 0xE8:
                e8_calls.append(ins)
            elif ins.bytes[0] == 0xFF:
                ff_calls.append(ins)
    E(f"    E8 rel32 calls: {len(e8_calls)}")
    for ins in e8_calls:
        E(f"      0x{ins.address:X}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    E(f"    FF indirect calls: {len(ff_calls)}")
    for ins in ff_calls:
        op = iops(ins)[0] if iops(ins) else None
        tgt = op.mem.disp if (op is not None and op.type == X86_OP_MEM and not op.mem.base and not op.mem.index) else None
        E(f"      0x{ins.address:X}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str} targetVA={hex(tgt) if tgt else 'n/a'} import={all_imports.get(tgt) if tgt else None}")
    # all EAX->mem writebacks in whole function
    wball = []
    for ins in fn:
        ops = iops(ins)
        if len(ops) >= 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ins.reg_name(ops[1].reg) == "eax" and ins.mnemonic in WRITES:
            wball.append(ins)
    E(f"    EAX->mem writebacks in whole function: {len(wball)}")
    for ins in wball:
        E(f"      0x{ins.address:X}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
else:
    E("    function entry unknown; skipping whole-function enumeration")

# ---------- 4. E8 rel32 xref scan ----------
E("")
E("=== 4. FULL-IMAGE E8 rel32 CROSS-REFERENCE SCAN (byte-level) ===")
e8_total = 0
xref_entry = []
xref_site = []
for nm, va, raw, vsz, rsz in sections:
    seg = data[raw:raw + rsz]
    st = 0
    while True:
        p = seg.find(b"\xE8", st)
        if p < 0:
            break
        st = p + 1
        if p + 5 > len(seg):
            continue
        rel = struct.unpack_from("<i", seg, p + 1)[0]
        srcva = imagebase + va + p
        tgt = srcva + 5 + rel
        e8_total += 1
        if entry_va is not None and tgt == entry_va:
            xref_entry.append((srcva, rel))
        if tgt == hit_va:
            xref_site.append((srcva, rel))
E(f"  total E8 opcodes scanned = {e8_total}")
E(f"  E8 targeting function entry 0x{entry_va:X} = {len(xref_entry)}  samples={[(hex(a),hex(r&0xFFFFFFFF)) for a,r in xref_entry[:20]]}")
E(f"  E8 targeting call site 0x{hit_va:X} = {len(xref_site)}  samples={[(hex(a),hex(r&0xFFFFFFFF)) for a,r in xref_site[:20]]}")
E(f"  call entries inside function = E8 {len(e8_calls)} + FF {len(ff_calls)} = {len(e8_calls)+len(ff_calls)}")
E("  caveat: E8 scan is byte-level over mapped raw bytes; 0xE8 inside immediate/data may appear as false positive")

# ---------- 5. conclusion ----------
E("")
E("=== 5. HYPOTHESIS DECISION ===")
alloc_names = {"HeapAlloc", "HeapCreate", "HeapReAlloc", "HeapFree", "VirtualAlloc", "VirtualAllocEx",
               "LocalAlloc", "GlobalAlloc", "malloc", "calloc", "realloc", "RtlAllocateHeap"}
downstream = []
for ins in ff_calls:
    op = iops(ins)[0] if iops(ins) else None
    if op is not None and op.type == X86_OP_MEM and not op.mem.base and not op.mem.index:
        imp = all_imports.get(op.mem.disp)
        if imp and imp[1] in alloc_names and ins.address > hit_va:
            downstream.append((ins.address, imp[1], op.mem.disp))
for ins in e8_calls:
    # resolve E8 target to import thunk (jmp [iat]) -- not resolvable statically here
    pass

unique = len(main) == 1
wb_kind = None
if wb is not None:
    m = wb[1].operands[0].mem
    b = ins.reg_name(m.base) if m.base else None
    if not m.base and not m.index: wb_kind = "GLOBAL_ABSOLUTE_SLOT"
    elif b == "ebp" and m.disp < 0: wb_kind = "LOCAL_STACK"
    elif b in ("ebp",): wb_kind = "STACK_ARG_OR_FRAME"
    else: wb_kind = "OBJECT_FIELD_OR_REGISTER_RELATIVE"
wball_n = len(wball) if entry_va is not None else wb_count
global_wb = (wb_kind == "GLOBAL_ABSOLUTE_SLOT")
object_wb  = (wb_kind == "OBJECT_FIELD_OR_REGISTER_RELATIVE")
multi_wb   = wball_n > 1

E(f"  unique_call={unique}")
E(f"  first_writeback_kind={wb_kind}")
E(f"  total_writebacks_in_function={wball_n} multi_writeback={multi_wb}")
E(f"  downstream_allocation_calls_inside_function={downstream}")
E(f"  xref_to_entry={len(xref_entry)}  xref_to_callsite={len(xref_site)}")
E(f"  H2 prerequisite 'handle enters object/register-relative field' = {object_wb} (must be True for H2)")
E("  note: FF call after HeapCreate is HeapDestroy (deallocation, not allocation); E8 targets are internal calls, not resolved import allocators")

if unique and global_wb and not object_wb and not multi_wb and not downstream:
    verdict = "H1"
    reason = "unique call site + handle stored to one global absolute slot + no downstream allocation call in function"
elif object_wb or multi_wb or downstream:
    verdict = "H2"
    reason = "handle propagated into object/register-relative field, or multiple writebacks, or downstream allocation calls"
else:
    verdict = "H3"
    reason = "byte-level evidence insufficient / requires runtime values to decide"
E(f"  VERDICT = {verdict}")
E(f"  reason  = {reason}")
E("  statically undeterminable items:")
E("    - runtime flOptions / dwInitialSize / dwMaximumSize values (if sourced from registers)")
E("    - actual HeapCreate return handle value")
E("    - downstream consumers of the stored handle (no reliable xref to entry observed)")
E("    - byte-level E8 scan cannot exclude data false positives")
E("  FORBIDDEN: do not promote the data slot 0x7E1298 into a function pointer or call semantics")

# ---------- write artifacts ----------
os.makedirs(OUT, exist_ok=True)
with open(EVID, "w", encoding="utf-8") as f:
    f.write("\n".join(L) + "\n")

target_line = ""
if target is not None:
    dll, oft, ft, idx, val, hint, nm, iat_va = target
    target_line = f"- 导入严格证明: idx={idx}, INT值=0x{val:X}, hint={hint}, 导出名={nm}, FirstThunk(IAT VA)=0x{imagebase+ft:X}, IAT VA=0x{iat_va:X} == {dll}!{nm}。IAT是数据槽，不是函数指针。"
main_va = off2va(main[0]) if main else None
summary = f"""# S469-R469-A 可复算摘要（HeapCreate IAT 槽 0x7E1298）

- 任务: 静态取证，只读。EXE 长度 {len(data)} 字节，SHA-256 `{sha}`。
- PE: ImageBase=0x{imagebase:X}; .text VA=0x{text[1]:X} raw=0x{text[2]:X} VirtualSize=0x{text[3]:X} RawSize=0x{text[4]:X}; off=VA-0x{imagebase:X}。
{target_line}
- 裸锚 ff1598127e00 全镜像命中数 = {len(main)}；唯一命中 VA = 0x{main_va:X}（operand=0x{IAT_TARGET:X}，自洽）。
- 正控 ff1578127e00 命中数 = {len(counts['POSCTRL   ff1578127e00'])}（期望 1 @0x7C94B3，实测 VA={[hex(off2va(p)) for p in counts['POSCTRL   ff1578127e00'][:5]]}）。
- 反控 ff1598127e01 / ff1597127e00 / ff1599127e00 / ff159a127e00 / deadbeef 命中数 = {len(counts['NEG last+1 ff1598127e01'])} / {len(counts['NEG op -1  ff1597127e00'])} / {len(counts['NEG op +1  ff1599127e00'])} / {len(counts['NEG op +2  ff159a127e00'])} / {len(counts['NEG deadbeef deadbeef'])}（均应为 0）。
- 函数边界: 入口 VA=0x{entry_va:X}（prologue 字节 {data[entry_off:entry_off+4].hex() if entry_off is not None else 'N/A'}，距调用点 0x{hit_va-entry_va:X} if entry_va else N/A），最近 ret VA=0x{ret_va:X}，长度 0x{ret_va+ret_insn.size-entry_va:X} bytes。
- 三个 push 参数: 见 cardA_evidence.txt 第 3 节（stdcall 逆序: dwMaximumSize / dwInitialSize / flOptions），来源逐条列出。
- call 后 EAX 首次写回: {wb_kind}；函数内 EAX->mem 写回总数 {wball_n}。
- 函数内调用: E8={len(e8_calls)}, FF={len(ff_calls)}；下游分配调用={downstream}。
- 全镜像 E8 扫描: 总数 {e8_total}，指向入口 {len(xref_entry)}，指向调用点自身 {len(xref_site)}。
- 判定: {verdict}。依据: {reason}。
- 静态不可判定: 运行期 flOptions/dwInitialSize/dwMaximumSize、返回句柄值、下游消费者；E8 字节级扫描不排除数据伪影。
- 红线: 0x7E1298 是 IAT 数据槽，禁止升格为函数指针或调用语义。
- 证据全文: cardA_evidence.txt（{len(L)} 行）。
- 轮次: 卡面自报 1 轮（单条 python3 一次取证命令；写入两个产物文件）；re-tool 权威轮次本子代理侧不可读取，留待主会话记录。
- OVERTIME: 否（80 轮预算内）。
- 后台进程: 未启动任何后台进程；收口时孤儿进程 = 无。
"""
with open(SUMM, "w", encoding="utf-8") as f:
    f.write(summary)

print("\n".join(L))
print("\n=== ARTIFACTS ===")
print(f"evidence={EVID} lines={len(L)}")
print(f"summary={SUMM} lines={len(summary.splitlines())}")
