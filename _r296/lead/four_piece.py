#!/usr/bin/env python3
"""R296Q four-piece append with wx backup, pre/post sha and CR assertions."""
import hashlib, os, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
BASE = ROOT + "/lead/next_re_20261117_r14/R17_LEAD_BASELINE"
STAMP = time.strftime("%Y%m%d_%H%M%S")

FILES = {
    "R14":   (ROOT + "/lead/next_re_20261117_r14/R14_COMMON.md",
              "\n\n## 2.500 R296Q static main attack: 0x7e5bc4 store bodies and 0x7e5c24 base-vptr identity\n"
              "Q1: do the 13 immediate stores of head 0x7e5bc4 collapse into a few constructor-shaped bodies with direct callers? No. "
              "They span 12 distinct ret-bounded bodies; one body at 0x49db6a holds two stores and the other eleven hold one each. "
              "Destination classes are 8 dword ptr [esi], 2 dword ptr [eax], 2 dword ptr [esp + offset], 1 dword ptr [ebp + 0x2914]; "
              "store opcodes are c706 8, c700 2, c744 2, c785 1. Only 0x49db6a has push esi in its first four rows and none has mov esi, ecx. "
              "All 12 body entries and plus-one fake entries have zero direct e8 call hits; this is a negative-only observation because no positive control for the call detector was emitted. "
              "Card A row_count is emitted rows, not body size, H2. "
              "Q2: is 0x7e5c24 a derived-class vtable whose slot0 confirms an override? No. It is the canonical vtable of ?$VectorClass@PAD, "
              "the base of ?$DynamicVectorClass@PAD at 0x7e5bc4. Both RTTI chains are confirmed by PE bytes: COL signature zero, type descriptor at COL plus 12, "
              "x86 MSVC inline names at type descriptor plus 8, and seven LE32 slots matching symbols.json. Slot0 at 0x7e5c24 is 0x49efa0, distinct from 0x49ee10; "
              "the store at 0x49ee16 installs a base-class vptr, not a derived override, H1. "
              "Free executor 1629 hy4flash-free 25 turns 285 s no OVERTIME, executor 1630 hy4flash-free 12 turns 341 s no OVERTIME, both 80 requested; "
              "auditor 1631 deepseek 21 turns 445 s no OVERTIME, P1 to P10 all PASS. Lead rule-D recomputation 77 of 77 PASS after correcting three lead classifier bugs. "
              "Gate rc=1 with C16 hollowed sections 348 and 350 and C16b unpinned 84, unchanged failure classes. "
              "No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphans. Evidence _r296/EVIDENCE_R296Q.md.\n"),
    "LED":   (ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md",
              "\n\n## §1550 R296Q static main attack: store-body census and base-vptr correction\n"
              "The 13 immediate stores of vtable head 0x7e5bc4 span 12 distinct ret-bounded bodies with mixed this-register handling and mixed destination classes, so they are not one constructor family. "
              "Destination distribution is 8 esi, 2 eax, 2 esp-offset and 1 ebp-offset; opcode distribution is c706 8, c700 2, c744 2, c785 1. "
              "All 12 body entries have zero direct e8 call hits with a no-positive-control caveat. "
              "PE and symbols.json confirm that 0x7e5c24 is ?$VectorClass@PAD, the base of ?$DynamicVectorClass@PAD whose vtable is 0x7e5bc4; "
              "the 0x49ee16 store is a base-class vptr install with slot0 0x49efa0, not a derived-vptr override. "
              "Both canonical RTTI chains and both seven-slot vtables match PE bytes. Lead rule-D 77 of 77 PASS. Evidence _r296/EVIDENCE_R296Q.md.\n"),
    "LOCK":  (ROOT + "/lead/LEAD_LOCK",
              " DDDD · R296Q 收口. 0x7e5bc4 的 13 处立即数写槽分布于 12 个 ret 界体，this 寄存器与目的类别混杂，零直接调用但缺正控；"
              "0x7e5c24 经 PE 与 symbols.json 双重确认为 ?$VectorClass@PAD，即 0x7e5bc4 的基类虚表，0x49ee16 写入是基类虚表安装而非派生覆盖，slot0 0x49efa0 与 0x49ee10 不同。"
              "free #1629 25 轮、#1630 12 轮无 OVERTIME，audit #1631 21 轮 P1 至 P10 全 PASS，规则 D 77/77 PASS。"
              "门禁 C16/C16b FAIL，C16b unpinned 84。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296/EVIDENCE_R296Q.md。"),
    "BOARD": (ROOT + "/lead/next_re_20261117_r14/STATUS_BOARD.md",
              "\n## 第 296 轮 R296Q 静态本体收口\n"
              "13 处 0x7e5bc4 写槽分布于 12 个 ret 界体，目的类别 8 esi、2 eax、2 esp、1 ebp，opcode c706 8、c700 2、c744 2、c785 1；"
              "12 个入口零直接 e8 调用但缺正控。0x7e5c24 为 ?$VectorClass@PAD 基类虚表，slot0 0x49efa0，0x49ee16 写入属基类虚表安装而非派生覆盖；"
              "两条 RTTI 链和七槽虚表均由 PE 字节复现。free #1629 25 轮、#1630 12 轮、audit #1631 21 轮均无 OVERTIME，P1 至 P10 全 PASS，规则 D 77/77 PASS。"
              "门禁 C16/C16b FAIL，C16b unpinned 84，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296/EVIDENCE_R296Q.md。\n"),
}
EXPECT_CR = {"R14": 1081, "LED": 337, "LOCK": 137, "BOARD": 0}

def sha(b): return hashlib.sha256(b).hexdigest()

for key, (path, append) in FILES.items():
    old = open(path, "rb").read()
    assert old.count(bytes([13])) == EXPECT_CR[key], f"{key} pre-CR mismatch"
    # newline discipline: board and R14 sections are LF-only; all appends use LF
    assert b"\r" not in append.encode(), f"{key} append has CR"
    ap = append.encode()
    if key == "LOCK" and not old.endswith(bytes([10])):
        ap = b"\n" + ap
    new = old + ap
    assert new.count(bytes([13])) == EXPECT_CR[key], f"{key} post-CR mismatch"
    # preserve existing byte count except append
    assert new.startswith(old), f"{key} prefix changed"
    bak = f"{BASE}/SUPERSEDED.R296Q_FOURPIECE_{key}_{STAMP}.bak"
    with open(bak, "xb") as f:
        f.write(old)
    assert open(bak, "rb").read() == old, f"{key} backup readback"
    # single write
    with open(path, "wb") as f:
        f.write(new)
    back = open(path, "rb").read()
    assert back == new, f"{key} write readback"
    assert back.count(bytes([13])) == EXPECT_CR[key], f"{key} final CR"
    print(f"{key} old_sha={sha(old)} new_sha={sha(back)} old_cr={old.count(bytes([13]))} new_cr={back.count(bytes([13]))} append_bytes={len(ap)} backup={os.path.basename(bak)}")

# board line count check
board = open(FILES["BOARD"][0], "rb").read()
print(f"BOARD_LINES={board.count(bytes([10]))} BOARD_LEDGER_LINES={sum(1 for _ in open(FILES['LED'][0], 'rb'))}")
