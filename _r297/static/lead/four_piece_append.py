#!/usr/bin/env python3
"""R297S four-piece append with wx backup, pre/post sha and CR assertions."""
import hashlib, os, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
BASE = ROOT + "/lead/next_re_20261117_r14/R17_LEAD_BASELINE"
STAMP = time.strftime("%Y%m%d_%H%M%S")

FILES = {
    "R14":   (ROOT + "/lead/next_re_20261117_r14/R14_COMMON.md",
              "\n\n## 2.501 R297S static main attack: calibrated call census and four PAD vtable chains\n"
              "Q1: do the 12 ret-bounded bodies that store vtable head 0x7e5bc4 have direct e8 callers after detector calibration, "
              "and can decoded syntax separate DynamicVectorClass initialization from embedded or temporary placement? H1: the known e8 "
              "positive control at 0x40100a decodes to 0x407100 and a one-byte fake displacement maps to 0x4070ff with zero hits; "
              "all 12 real body entries and 12 plus-one fake entries have zero computed-target and zero operand-text direct callers. "
              "Strict classification gives 0 pure init bodies and 12 embedded or temporary placement bodies; the looser card-sentence reading gives 7 bodies with some init indicator but 0 pure init, because all 12 also satisfy the embedded or temporary indicator. "
              "Every first vptr store is at least 26 rows into the emitted body slice, so no early constructor-store shape exists. "
              "Q2: are 0x7e5be4 and 0x7e5c04 canonical PAD hierarchy vtables and do all four PAD vtables have decoded cross-references? H1: "
              "0x7e5bc4, 0x7e5be4, 0x7e5c04 and 0x7e5c24 all have canonical RTTI chains in PE bytes: COL signature zero and plus-12 type descriptor equals JSON, "
              "type descriptor plus 8 inline name matches, and seven LE32 vtable slots equal JSON vfuncs, with plus-one byte controls differing. "
              "Whole-TSV operand census is 13, 2, 7 and 6 hits; fake plus-one tokens are all zero; decoded classes are 13/13/0/0, 2/2/0/0, 7/4/0/3 and 6/6/0/0 for total, immediate stores, reads and other. "
              "Free executor 1633 hy4flash-free 41 turns 691 s with OVERTIME versus 8 min budget, executor 1634 hy4flash-free 12 turns 216 s no OVERTIME, both requested 80. "
              "Lead independent recomputation 62 of 62 PASS after three lead classifier fixes plus 20 of 20 artifact checks. "
              "Gate rc=1 unchanged with C16 hollowed sections 348 and 350 and C16b unpinned 85. "
              "No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphans. Evidence _r297/EVIDENCE_R297S.md.\n"),
    "LED":   (ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md",
              "\n\n## §1551 R297S static main attack: calibrated zero callers and four-vtable PAD chain\n"
              "The direct e8 detector was calibrated with the known call at 0x40100a to 0x407100 and a negative one-byte displacement to 0x4070ff. "
              "All 12 distinct ret-bounded body entries that store 0x7e5bc4 have zero computed-target e8 callers and zero operand-text callers; "
              "all 12 plus-one fake entries also have zero. No body has an early constructor-store shape: strict classification gives 0 pure init bodies and 12 embedded or temporary placement bodies, "
              "while the looser card-sentence reading gives 7 with some init indicator and 0 pure init. "
              "PE bytes and symbols.json independently confirm four canonical PAD vtables 0x7e5bc4, 0x7e5be4, 0x7e5c04 and 0x7e5c24, each with a canonical RTTI chain, "
              "seven matching slots and differing plus-one byte controls. Whole-TSV census counts are 13, 2, 7 and 6 with four fake plus-one tokens at zero. "
              "Lead rule-D recomputation 62 of 62 PASS and artifact checks 20 of 20 PASS. Evidence _r297/EVIDENCE_R297S.md.\n"),
    "LOCK":  (ROOT + "/lead/LEAD_LOCK",
              " EEEE · R297S 收口. 直调检测器经 0x40100a 到 0x407100 正控与 0x4070ff 单字节负控校准后，12 个写 0x7e5bc4 的 ret 界体入口及 12 个 plus-one 伪入口均为零计算目标 e8 调用、零 operand-text 调用；"
              "严格口径 0 个纯 init 体、12 个 embedded/temporary 体，宽松口径 7 体带 init 指示但纯 init 仍为 0，首处虚表写入均距体首至少 26 行。"
              "0x7e5bc4、0x7e5be4、0x7e5c04、0x7e5c24 四条 PAD 虚表链的 COL、TD、inline name、七槽虚表与 PE 字节及 symbols.json 一致，TSV 命中 13/2/7/6，四个 plus-one 伪值全零。"
              "free #1633 41 轮 691 秒有 OVERTIME，#1634 12 轮 216 秒无 OVERTIME，均申请 80 轮；规则 D 62/62 PASS、产物核验 20/20 PASS。"
              "门禁 C16/C16b FAIL，C16b unpinned 85。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297/EVIDENCE_R297S.md。"),
    "BOARD": (ROOT + "/lead/next_re_20261117_r14/STATUS_BOARD.md",
              "\n## 第 297 轮 R297S 静态本体收口\n"
              "直调检测器正控 0x40100a 到 0x407100 与负控 0x4070ff 均成立；12 个 0x7e5bc4 写槽 ret 界体入口及 plus-one 伪入口全部零直接 e8 调用与零 operand-text 调用。"
              "严格口径 0 个纯 init 体、12 个 embedded/temporary 体，宽松口径 7 体带 init 指示但纯 init 为 0，首处虚表写入均距体首至少 26 行。"
              "0x7e5bc4、0x7e5be4、0x7e5c04、0x7e5c24 四条 PAD 虚表链经 PE 字节与 symbols.json 双证成立，TSV 命中 13/2/7/6，四个 plus-one 伪值全零；"
              "free #1633 41 轮有 OVERTIME、#1634 12 轮无 OVERTIME，均申请 80 轮；规则 D 62/62 PASS、产物核验 20/20 PASS。"
              "门禁 C16/C16b FAIL，C16b unpinned 85，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r297/EVIDENCE_R297S.md。\n"),
}
EXPECT_SHA = {
    "R14": "cda018aea8d12506d5b1c9548b688f51ce64644c8d7410dc2a621b8e584f2e03",
    "LED": "bef2cc22117fc99c585cd39bb499f5d5477692d1d3878606c647b631406061cf",
    "LOCK": "336dac9745eb4541adbdb08ba486d75550db4d2f377407396dc71172cee825b0",
    "BOARD": "e9448a92a0f09ca334cffdfb29f59b300d49b437769403cb3a54010858648a90",
}
EXPECT_CR = {"R14": 1081, "LED": 337, "LOCK": 137, "BOARD": 0}

def sha(b):
    return hashlib.sha256(b).hexdigest()

manifest = []
for key, (path, append) in FILES.items():
    old = open(path, "rb").read()
    assert sha(old) == EXPECT_SHA[key], f"{key} pre-sha mismatch"
    assert old.count(bytes([13])) == EXPECT_CR[key], f"{key} pre-CR mismatch"
    ap = append.encode("utf-8")
    assert b"\r" not in ap, f"{key} append has CR"
    assert b"`" not in ap, f"{key} append has backtick"
    if key == "LOCK":
        assert not old.endswith(b"\n"), "LEAD_LOCK append requires no leading newline"
        assert ap.startswith(b" "), "LEAD_LOCK append must start with a space"
    else:
        assert old.endswith(b"\n"), f"{key} should end with newline"
    backup = f"{BASE}/{STAMP}_R297S_{key}.bak"
    with open(backup, "xb") as bf:
        bf.write(old)
    bdata = open(backup, "rb").read()
    assert sha(bdata) == sha(old), f"{key} backup mismatch"
    new = old + ap
    with open(path, "wb") as f:
        f.write(new)
    got = open(path, "rb").read()
    assert got == new, f"{key} readback mismatch"
    assert got.count(bytes([13])) == EXPECT_CR[key], f"{key} post-CR mismatch"
    assert sha(got) == sha(new), f"{key} post-sha mismatch"
    manifest.append((key, path, backup, sha(old), sha(got), len(old), len(got)))

board = open(FILES["BOARD"][0], "rb").read()
assert board.count(bytes([13])) == 0
assert board.count(b"\n") <= 300, f"board lines {board.count(chr(10).encode())} exceeds 300"
for key, path, backup, oldsha, newsha, oldlen, newlen in manifest:
    print(f"{key} {oldsha[:16]} -> {newsha[:16]} bytes {oldlen}->{newlen} backup {backup}")
print(f"BOARD_LF={board.count(bytes([10]))}")
print("FOUR_PIECE_R297S_OK")
