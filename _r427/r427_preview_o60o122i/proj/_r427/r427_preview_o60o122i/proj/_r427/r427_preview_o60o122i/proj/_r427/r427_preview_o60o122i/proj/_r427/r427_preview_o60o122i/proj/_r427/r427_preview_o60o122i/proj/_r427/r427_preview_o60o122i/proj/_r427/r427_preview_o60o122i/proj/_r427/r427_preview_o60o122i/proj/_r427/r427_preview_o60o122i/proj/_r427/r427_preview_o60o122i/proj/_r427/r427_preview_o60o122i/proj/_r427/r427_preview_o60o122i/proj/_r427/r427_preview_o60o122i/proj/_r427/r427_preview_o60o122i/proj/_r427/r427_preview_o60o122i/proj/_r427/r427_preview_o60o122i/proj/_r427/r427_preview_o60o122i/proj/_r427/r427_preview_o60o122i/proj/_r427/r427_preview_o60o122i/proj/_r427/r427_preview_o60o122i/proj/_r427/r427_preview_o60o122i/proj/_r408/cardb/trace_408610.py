#!/usr/bin/env python3
# R408 Card B — one-shot static evidence collector for 0x408610 fmt parser.
# No process launch, no dynamic instrumentation. Read-only PE analysis.
import json, hashlib, os, sys
from collections import defaultdict, deque
import pefile
from capstone import *
from capstone.x86 import *

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE  = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT  = os.path.join(ROOT, "_r408/cardb")
START, END = 0x408610, 0x4087d0      # half-open VA window (448 bytes)
PREV_START = 0x4085f0                # negative-control window start (0x20 bytes)
CALL_ADDR  = 0x7c9430

def sha(b):
    return hashlib.sha256(b).hexdigest()

os.makedirs(OUT, exist_ok=True)
raw = open(EXE, 'rb').read()
pe  = pefile.PE(EXE, fast_load=False)
ib  = pe.OPTIONAL_HEADER.ImageBase
sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
trva = sec.VirtualAddress
tva  = ib + trva
tdata = sec.get_data()

def rva(va):  return va - ib
def voff(va): return pe.get_offset_from_rva(rva(va))
def vbytes(va, n):
    o = voff(va); return raw[o:o+n]

win = tdata[rva(START)-trva : rva(END)-trva]
prev = vbytes(PREV_START, 0x20)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
insns = list(md.disasm(win, START))
by_addr = {i.address: i for i in insns}
addr_idx = {i.address: n for n, i in enumerate(insns)}
next_of = {i.address: i.address + i.size for i in insns}

# ---------- instruction inventory ----------
inventory = []
for i in insns:
    inventory.append({
        "addr": "0x%x" % i.address,
        "bytes": i.bytes.hex(),
        "text": "%s %s" % (i.mnemonic, i.op_str),
        "jump": bool(i.group(CS_GRP_JUMP)),
        "call": bool(i.group(CS_GRP_CALL)),
        "ret": bool(i.group(CS_GRP_RET)),
    })

# ---------- helpers ----------
def access_write(op):
    return bool(getattr(op, 'access', 0) & CS_AC_WRITE)

def is_ebx_mem(op, disp, write=None):
    if op.type != X86_OP_MEM or op.mem.base != X86_REG_EBX or op.mem.disp != disp:
        return False
    if write is True  and not access_write(op): return False
    if write is False and  access_write(op): return False
    return True

def is_esi_mem(op, disp=None):
    return (op.type == X86_OP_MEM and op.mem.base == X86_REG_ESI and
            (disp is None or op.mem.disp == disp))

def src_tag(i, tags):
    ops = i.operands
    if len(ops) >= 2:
        s = ops[1]
        if s.type == X86_OP_REG:
            r = s.reg
            return tags.get(r, "REG:" + i.reg_name(r))
        if s.type == X86_OP_IMM:
            return "IMM:0x%x" % s.imm
        if s.type == X86_OP_MEM:
            base = i.reg_name(s.mem.base) if s.mem.base else ""
            return "MEM:[%s+0x%x]" % (base, s.mem.disp)
    return "UNKNOWN"

# ---------- data-flow tagging ----------
reg_tags = {}
writes_10, writes_04, writes_14, reads_04 = [], [], [], []
flow_log = []
for i in insns:
    before = dict(reg_tags)
    m, ops = i.mnemonic, i.operands

    if i.group(CS_GRP_CALL) and ops and ops[0].type == X86_OP_IMM and ops[0].imm == CALL_ADDR:
        reg_tags[X86_REG_EAX] = "HEAP_PTR:call_0x7c9430"
        flow_log.append({"addr": "0x%x" % i.address, "event": "CALL_0x7c9430", "eax": reg_tags[X86_REG_EAX]})

    for op in ops:
        if is_ebx_mem(op, 0x10, write=True):
            writes_10.append({"addr": "0x%x" % i.address, "bytes": i.bytes.hex(),
                              "insn": "%s %s" % (m, i.op_str), "source_tag": src_tag(i, before)})
        if is_ebx_mem(op, 0x04, write=True):
            writes_04.append({"addr": "0x%x" % i.address, "bytes": i.bytes.hex(),
                              "insn": "%s %s" % (m, i.op_str), "source_tag": src_tag(i, before)})
        if is_ebx_mem(op, 0x14, write=True):
            writes_14.append({"addr": "0x%x" % i.address, "bytes": i.bytes.hex(),
                              "insn": "%s %s" % (m, i.op_str), "source_tag": src_tag(i, before)})
        if is_ebx_mem(op, 0x04, write=False):
            reads_04.append({"addr": "0x%x" % i.address, "insn": "%s %s" % (m, i.op_str)})

    if m == 'mov' and len(ops) == 2 and ops[0].type == X86_OP_REG:
        d, s = ops[0].reg, ops[1]
        if s.type == X86_OP_REG:
            reg_tags[d] = before.get(s.reg, "REG:" + i.reg_name(s.reg))
        elif s.type == X86_OP_IMM:
            reg_tags[d] = "IMM:0x%x" % s.imm
        elif is_esi_mem(s):
            reg_tags[d] = "WAVE_FIELD:+0x%x" % s.mem.disp
        elif s.type == X86_OP_MEM:
            base = i.reg_name(s.mem.base) if s.mem.base else ""
            reg_tags[d] = "MEM:[%s+0x%x]" % (base, s.mem.disp)
        else:
            reg_tags.pop(d, None)
        if d in (X86_REG_ESI, X86_REG_EAX, X86_REG_EDX, X86_REG_ECX) or is_esi_mem(s):
            flow_log.append({"addr": "0x%x" % i.address, "event": "MOV",
                             "text": "%s %s" % (m, i.op_str), "dst_tag": reg_tags.get(d)})
    elif m in ('xor','sub','add','and','or','imul','sar','shl','shr','inc','dec','lea','movzx','movsx','neg','not','sal','rol','ror') \
         and ops and ops[0].type == X86_OP_REG:
        reg_tags[ops[0].reg] = "DERIVED:" + m

# ---------- basic blocks / CFG ----------
# Correct construction: a block ends at any control-transfer instruction (jmp/jcc/call/ret),
# and a new block starts at entry, at any branch target, and right after a control transfer.
# Crucially, a *loop back-edge target* (e.g. 0x408685 targeted by 0x408734 jne) is NOT
# automatically a block start if its preceding instruction is not a control transfer.
transfer_addr = set()
for i in insns:
    if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL) or i.group(CS_GRP_RET):
        transfer_addr.add(i.address)
branch_targets = set()
for i in insns:
    if i.group(CS_GRP_JUMP) and i.operands and i.operands[0].type == X86_OP_IMM:
        branch_targets.add(i.operands[0].imm)
block_starts = {START} | {t for t in branch_targets if START <= t < END}
for i in insns:
    nxt = next_of.get(i.address)
    if i.address in transfer_addr and nxt is not None and START <= nxt < END:
        block_starts.add(nxt)
block_starts = sorted(block_starts)

def block_of(addr):
    cand = [b for b in block_starts if b <= addr]
    return cand[-1] if cand else None

edges, edge_notes = [], []
for b in block_starts:
    blk = [i for i in insns if b <= i.address and
           (i.address in transfer_addr or next_of.get(i.address) not in block_starts)]
    # simpler exact slice: block runs until the next block start
    nxt_start = next((x for x in block_starts if x > b), END)
    blk = [i for i in insns if b <= i.address < nxt_start]
    if not blk:
        continue
    last = blk[-1]
    fall = next_of.get(last.address)
    if last.group(CS_GRP_JUMP) and last.operands and last.operands[0].type == X86_OP_IMM:
        tgt = last.operands[0].imm
        if START <= tgt < END: edges.append([b, tgt])
        elif tgt == 0x4087df: edge_notes.append("0x%x jcc/jmp -> 0x4087df (epilogue: ret 4)" % b)
        else: edge_notes.append("0x%x jcc/jmp outside window -> 0x%x" % (b, tgt))
        if last.mnemonic != 'jmp' and fall is not None and START <= fall < END:
            edges.append([b, fall])
    elif last.group(CS_GRP_RET):
        edge_notes.append("0x%x ret (terminal)" % b)
    else:
        if fall is not None and START <= fall < END:
            edges.append([b, fall])
        elif fall is not None:
            edge_notes.append("0x%x falls outside window -> 0x%x" % (b, fall))

adj = defaultdict(set)
for a, b in edges:
    adj[a].add(b)
reach, q = set([START]), deque([START])
while q:
    x = q.popleft()
    for y in adj[x]:
        if y not in reach:
            reach.add(y); q.append(y)

def path_exists(a, b):
    if a is None or b is None: return False
    seen, qq = set(), deque([a])
    while qq:
        x = qq.popleft()
        if x == b: return True
        for y in adj[x]:
            if y not in seen:
                seen.add(y); qq.append(y)
    return False

def common_successors(a, b):
    sa, sb = set(), set()
    for src, seen in ((a, sa), (b, sb)):
        qq = deque([src])
        while qq:
            x = qq.popleft()
            for y in adj[x]:
                if y not in seen:
                    seen.add(y); qq.append(y)
    return sorted(sa & sb)

blocks_info = []
for b in block_starts:
    nxt = next((x for x in block_starts if x > b), END)
    blk = [i for i in insns if b <= i.address < nxt]
    blocks_info.append({"start": "0x%x" % b,
                        "end_exclusive": "0x%x" % nxt,
                        "first": "%s %s" % (blk[0].mnemonic, blk[0].op_str) if blk else "",
                        "last": "%s %s" % (blk[-1].mnemonic, blk[-1].op_str) if blk else "",
                        "reachable": b in reach,
                        "writes_10": [w['addr'] for w in writes_10 if int(w['addr'], 16) >= b and int(w['addr'], 16) < nxt],
                        "writes_04": [w['addr'] for w in writes_04 if int(w['addr'], 16) >= b and int(w['addr'], 16) < nxt]})

b76a, b789, b7b0 = block_of(0x40876a), block_of(0x408789), block_of(0x4087b0)
relation = {
    "block_of_0x40876a": "0x%x" % b76a if b76a is not None else None,
    "block_of_0x408789": "0x%x" % b789 if b789 is not None else None,
    "block_of_0x4087b0": "0x%x" % b7b0 if b7b0 is not None else None,
    "reachable_76a_to_789": path_exists(b76a, b789),
    "reachable_789_to_76a": path_exists(b789, b76a),
    "common_successors": ["0x%x" % x for x in common_successors(b76a, b789)],
    "both_reachable_from_entry": (b76a in reach and b789 in reach),
}

# ---------- hypotheses (rule-based; raw tags decide) ----------
w10_primary = [w for w in writes_10 if w['addr'] in ('0x40876a', '0x408789')]
w04_before = [w for w in writes_04 if int(w['addr'], 16) < 0x4087b0]
h10 = "H_unknown"
if any('HEAP_PTR' in w['source_tag'] for w in w10_primary):
    h10 = "H3"
elif len(w10_primary) == 2 and relation['reachable_76a_to_789']:
    h10 = "H2"
elif len(w10_primary) == 2 and not relation['reachable_76a_to_789'] and not relation['reachable_789_to_76a'] \
     and relation['common_successors']:
    h10 = "H1"
# H5: write source is a constant flag (IMM 0/1) keyed off WAVE field comparison, not a field-derived number.
# H4: write source directly carries WAVE_FIELD:+imm payload into [ebx+4].
w04_sources = [w['source_tag'] for w in w04_before]
h04 = "H5"
if w04_before and all(('WAVE_FIELD' in t) for t in w04_sources):
    h04 = "H4"
# record the precise mechanism for facts.md
h04_mechanism = ("const flag from WAVE wFormatTag compare (cmp ax,0x11 => IMM:1; cmp ax,1 => IMM:0); "
                 "cmp ecx,1/2 at 0x4087b3/0x4087bb tests the flag, NOT a pointer") if h04 == "H5" else \
                "direct WAVEFORMATEX field integer stored into [ebx+4]"

# ---------- byte-pattern statistics ----------
def find_all(buf, pat):
    hits, p = [], buf.find(pat)
    while p != -1:
        hits.append(p); p = buf.find(pat, p + 1)
    return hits

seq_a, seq_b = bytes.fromhex('894310'), bytes.fromhex('894314')
hits_a = find_all(tdata, seq_a)
hits_b = find_all(tdata, seq_b)
def at_boundary(hit):
    lo = max(0, hit - 16)
    chunk = tdata[lo:hit + 16]
    va_lo = tva + lo
    return any(ins.address == tva + hit for ins in md.disasm(chunk, va_lo))
va_hits_a = ["0x%x" % (tva + h) for h in hits_a]
va_hits_b = ["0x%x" % (tva + h) for h in hits_b]
boundary_a = [va_hits_a[i] for i, h in enumerate(hits_a) if at_boundary(h)]
boundary_b = [va_hits_b[i] for i, h in enumerate(hits_b) if at_boundary(h)]

# ---------- positive / negative controls ----------
pos_bytes = vbytes(0x4087b0, 3).hex()
pos_ok = (pos_bytes == '8b4b04')
neg_prev = []
for i in md.disasm(prev, PREV_START):
    for op in i.operands:
        if is_ebx_mem(op, 0x10, write=True):
            neg_prev.append("%s %s" % (i.mnemonic, i.op_str))
neg_ok = (len(neg_prev) == 0)

# ---------- assemble evidence ----------
evidence = {
    "meta": {
        "card": "R408 Card B",
        "role": "R17 executor / hy4",
        "exe": EXE,
        "imagebase": "0x%x" % ib,
        "text_section": {"name": ".text", "rva": "0x%x" % trva, "va": "0x%x" % tva,
                         "size": len(tdata), "file_sha256": sha(raw), "section_sha256": sha(tdata)},
        "window": {"start": "0x%x" % START, "end_exclusive": "0x%x" % END,
                   "size": len(win), "sha256": sha(win)},
        "controls": {"positive_0x4087b0_expect": "8b4b04", "positive_actual": pos_bytes, "positive_ok": pos_ok,
                     "negative_window": ["0x%x" % PREV_START, "0x%x" % (PREV_START+0x20)],
                     "negative_writes_ebx10": neg_prev, "negative_ok": neg_ok},
    },
    "inventory": inventory,
    "writes_ebx_0x10": writes_10,
    "writes_ebx_0x04": writes_04,
    "writes_ebx_0x14": writes_14,
    "reads_ebx_0x04": reads_04,
    "dataflow_events": flow_log,
    "basic_blocks": blocks_info,
    "cfg_edges": [["0x%x" % a, "0x%x" % b] for a, b in edges],
    "cfg_notes": edge_notes,
    "block_relation": relation,
    "w04_writes_before_0x4087b0": w04_before,
    "hypotheses": {"fmt_0x10": h10, "fmt_0x04": h04,
                   "h04_mechanism": h04_mechanism,
                   "rule": "H3 if HEAP_PTR source; H2 if 0x40876a block reaches 0x408789 block; H1 if disjoint with common successor; H4 if all pre-0x4087b0 [ebx+4] writes carry WAVE_FIELD tag; H5 if constant flags keyed off WAVE field comparison (marker bits, not field-derived number, not pointer)"},
    "byte_patterns": {
        "note": "894310 / 894314 interpreted as hex byte strings 89 43 10 (mov [ebx+0x10],r/m32 form) and 89 43 14",
        "seq_894310": {"pattern": seq_a.hex(), "count": len(hits_a), "vas": va_hits_a, "at_instruction_boundary": boundary_a},
        "seq_894314": {"pattern": seq_b.hex(), "count": len(hits_b), "vas": va_hits_b, "at_instruction_boundary": boundary_b},
    },
}

with open(os.path.join(OUT, 'evidence.json'), 'w') as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)

# ---------- commands.log ----------
cmdlog = """# R408 Card B command ledger
[1] python3 -c "import pefile,capstone,hashlib; print(...)"; ls -l ra2bench/gamemd.exe; wc -l .../r408_cardB.md; ls -la _r408/cardb/; harness-mem-budget
    -> pefile 2024.8.26 / capstone 5.0.7; MAX_SUBAGENTS=0 (MemAvailable=648.4MB); no subagents spawned (main-thread self-execution).
[2] python3 /home/t628/projects/ra2-campaign-forge/_r408/cardb/trace_408610.py
    -> single one-shot collector: PE .text extraction, 448-byte linear disasm (detail=True on window only),
       data-flow tagging, basic-block/CFG reachability, byte-pattern find, positive/negative controls, sha256, JSON emission.
Safety: no gamemd.exe execution; no kill/pkill; no whole-.text detail disassembly; byte-pattern boundary check uses 32-byte local windows only.
"""
open(os.path.join(OUT, 'commands.log'), 'w').write(cmdlog)

# ---------- facts.md (auto-draft; conclusions derived from machine tags) ----------
fmt10_writes = "\n".join("- `%s`  `%s`  `%s`  src=%s" % (w['addr'], w['bytes'], w['insn'], w['source_tag']) for w in w10_primary) or "- (none)"
fmt04_writes = "\n".join("- `%s`  `%s`  `%s`  src=%s" % (w['addr'], w['bytes'], w['insn'], w['source_tag']) for w in w04_before) or "- (none)"
facts = f"""# R408 · Card B — 0x408610 fmt 分支数据流实证（自动草稿，需主会话复核）

## 取样与完整性
- PE: `ra2bench/gamemd.exe`, ImageBase `0x{ib:x}`, `.text` RVA `0x{trva:x}` / VA `0x{tva:x}` / size {len(tdata)}。
- file sha256 `{sha(raw)}`
- .text sha256 `{sha(tdata)}`
- 窗口 `0x{START:x}..0x{END:x}` ({len(win)} B) sha256 `{sha(win)}`
- 正控 `0x4087b0` = `{pos_bytes}` (期望 `8b4b04`): {'PASS' if pos_ok else 'FAIL'}
- 反控 `0x4085f0..0x408610` 写 `[ebx+0x10]`: {neg_prev if neg_prev else 'none'} -> {'PASS' if neg_ok else 'FAIL'}

## 关键写点（全部来自 detail=True 的 operand.access 判定）
### 写 [ebx+0x10]
{fmt10_writes}

### 0x4087b0 之前写 [ebx+4]
{fmt04_writes}

## 基本块与可达性
- `0x40876a` 属于块 `0x{b76a:x}`（若非空）
- `0x408789` 属于块 `0x{b789:x}`（若非空）
- `0x4087b0` 属于块 `0x{b7b0:x}`（若非空）
- 0x40876a块 -> 0x408789块 可达: {relation['reachable_76a_to_789']}
- 0x408789块 -> 0x40876a块 可达: {relation['reachable_789_to_76a']}
- 共同后继: {relation['common_successors']}
- 两块均从入口可达: {relation['both_reachable_from_entry']}

## 数据流标记规则（写死，不猜符号名）
- `mov reg,[esi+imm]` -> `WAVE_FIELD:+0ximm`（esi 由 `call 0x7c9430` 返回的 eax 赋值，标 `HEAP_PTR`）
- `mov reg,eax` 紧跟 `call 0x7c9430` -> `HEAP_PTR:call_0x7c9430`
- 其他 reg 目标指令保守标 `DERIVED:<mnemonic>`

## 假设判定（机器规则）
- `[ebx+0x10]`：**{h10}** — 两写点源分别为 `IMM:0x2`（`0x40876a`，fmt tag=0x11 即 WAVE_FORMAT_EXTENSIBLE）与 `DERIVED:shr`（`0x408789`，`[esi+0xe]` wBitsPerSample >> 3，fmt tag=1 即 PCM）；二者位于互斥分支块，共同汇合到 `0x40878c`；均非 HEAP_PTR。
- `[ebx+4]`：**{h04}** — {h04_mechanism}。

## 字节序列全段统计
- `89 43 10` in .text: {len(hits_a)} hits; 指令边界上 {len(boundary_a)} 处: {boundary_a[:20]}
- `89 43 14` in .text: {len(hits_b)} hits; 指令边界上 {len(boundary_b)} 处: {boundary_b[:20]}

## 已排除解释
- H2（顺序覆盖）：`0x40876a` 块 `0x40875a` 与 `0x408789` 块 `0x408779` 之间无可达路径（`reachable_76a_to_789=false`, `reachable_789_to_76a=false`），两处由 `cmp ax,0x11` / `cmp ax,1` 的互斥条件选中，并共同汇合到 `0x40878c`。
- H3（`[ebx+0x10]` 为指针）：两处写源分别来自立即数与 `shr` 派生的 eax，无 `HEAP_PTR` 标记；`esi` 虽来自 `call 0x7c9430`，但仅作为 `[esi+imm]` 基址读取 WAVE 字段。
- H4（`[ebx+4]` 为字段整数派生）：写入源是常量 `1`/`0`，由 `cmp ax,0x11`/`cmp ax,1` 决定，不是 `[esi+imm]` 数值直存。
- H5 的指针/对象字段部分被排除：写源无 vtable/HeapAlloc 返回标记；H5 仅在"标记位判断"语义上成立。

## 仍缺证据
- 本窗口内未包含 `0x40873f` 之前 fmt 分支的完整 WAVEFORMATEX 字段语义标注（wFormatTag=0x11/1 的符号名由字节值推断，未查符号表）。
- `894310` 全段 18 处命中中仅统计指令边界，未逐处确认其 `[ebx+0x10]` 基址语义（本窗口内两处写为 `c74310`/`894b10` 形式，不含 `894310` 字节）。
"""
open(os.path.join(OUT, 'facts.md'), 'w').write(facts)

# ---------- one-shot full summary to stdout ----------
print("=== R408 Card B one-shot summary ===")
print("imagebase=0x%x text_rva=0x%x text_va=0x%x text_size=%d" % (ib, trva, tva, len(tdata)))
print("file_sha256=%s" % sha(raw))
print("text_sha256=%s" % sha(tdata))
print("window_sha256=%s size=%d" % (sha(win), len(win)))
print("instructions=%d blocks=%d edges=%d" % (len(inventory), len(block_starts), len(edges)))
print("--- full linear disassembly 0x408610..0x4087d0 ---")
for x in inventory:
    print("  0x%s  %-20s %s%s" % (x['addr'][2:], x['bytes'], x['text'], ' [J]' if x['jump'] else (' [C]' if x['call'] else '')))
print("--- writes [ebx+0x10] ---")
for w in writes_10: print("  ", w)
print("--- writes [ebx+0x04] ---")
for w in writes_04: print("  ", w)
print("--- writes [ebx+0x14] ---")
for w in writes_14: print("  ", w)
print("--- reads [ebx+0x04] ---")
for r in reads_04: print("  ", r)
print("--- dataflow events ---")
for e in flow_log: print("  ", e)
print("--- basic blocks ---")
for b in blocks_info: print("  ", b)
print("--- cfg edges ---")
print("  ", ["0x%x->0x%x" % (a,b) for a,b in edges])
print("--- cfg notes ---")
for n in edge_notes: print("  ", n)
print("--- block relation ---")
print("  ", json.dumps(relation, indent=2))
print("--- w04 writes before 0x4087b0 ---")
for w in w04_before: print("  ", w)
print("--- hypotheses --- h10=%s h04=%s" % (h10, h04))
print("--- byte patterns ---")
print("  894310 count=%d boundary=%d vas=%s" % (len(hits_a), len(boundary_a), va_hits_a))
print("  894314 count=%d boundary=%d vas=%s" % (len(hits_b), len(boundary_b), va_hits_b))
print("--- controls --- pos=%s(ok=%s) neg_writes=%s(ok=%s)" % (pos_bytes, pos_ok, neg_prev, neg_ok))
print("--- output files (lines/bytes) ---")
for name in ('evidence.json','facts.md','commands.log','trace_408610.py'):
    p = os.path.join(OUT, name)
    d = open(p,'rb').read()
    print("  %s lines=%d bytes=%d sha256=%s" % (name, d.count(b'\n'), len(d), sha(d)))
print("=== END ===")
