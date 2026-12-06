#!/usr/bin/env python3
# R305 four-piece append with wx backups, old sha/CR assertion, single write, readback.
import hashlib, os, sys, time

BASE = "lead/next_re_20261117_r14"
BK = os.path.join(BASE, "R17_LEAD_BASELINE")
TS = str(int(time.time()))

SPEC = [
    ("R14_COMMON.md", os.path.join(BASE, "R14_COMMON.md"), 1081,
     "R14",
     "\n## 2.476\n\n"
     "R305 static body evidence. Q1: with zero direct E8 calls to the 0x3f8 setter at 0x7cf768 and fall-through refuted by the ret at 0x7cf767, is it entered by an indirect register call or jmp from the 0xb78b94/98/9c descriptor table? H2 confirmed: zero rows in the whole TSV contain an immediate load of 0x7cf768 into a register, zero rows load or store that immediate in any descriptor-table callback slot, and zero immediate-load bodies contain an indirect dispatch association. The callback-table and same-body indirect-dispatch hypotheses are refuted at the exact-immediate byte level; arithmetic-derived entry or runtime landing points remain unresolved. Q2: what feeds ebx in the cmp ebx,eax gate at 0x7cfbdb and what do the two cmp dword [ebx+8],0 at 0x7cfbb4 and 0x7cfbd0 test? H1 confirmed: ebx is a descriptor-table cursor derived from 0xb78b98 through edx at 0x7cfb8f and 0x7cfbc7, and from 0xb78b8c through eax at 0x7cfb63/0x7cfb68, advanced in 0x14-byte strides at 0x7cfba6/0x7cfbba/0x7cfbd6; both compares test field +8 of that same descriptor and only a nonzero field retains the cursor into the gate. PE anchors 0x7cf767=c3, 0x7cf768=8b442404, 0x7cfbdb=3bd8, 0x7cfbdd=750e, 0x7cfbdf=e838020000. Corpus TSV 3677ef4c, PE 73201cc0. Lead recompute 20/20 PASS; executors #1533/#1534, audit #1535 pending collection. No gamemd launch, no whole-text detail, no orphan processes; gates and FACT_INDEX untouched. Evidence _r305/EVIDENCE_R305.md.\n"),
    ("GOAL_THREE_TARGETS_20261018.md", "lead/GOAL_THREE_TARGETS_20261018.md", 337,
     "LEDGER",
     "\n## §1526\n\n"
     "R305 ledger entry. Static main attack closed two R304 open items. Setter at 0x7cf768: zero direct E8 calls, zero immediate register loads of 0x7cf768, zero descriptor-table callback stores of that immediate, zero same-body indirect dispatch associations; H2, no statically discoverable exact-immediate entry. Descriptor gate: ebx sourced from 0xb78b98 base via edx and 0xb78b8c cursor via eax, 0x14 stride, field +8 nonzero filter at 0x7cfbb4 and 0x7cfbd0 before cmp ebx,eax at 0x7cfbdb and sole call at 0x7cfbdf; H1. Free executors #1533 and #1534 under hy4flash-free with 80 requested; audit #1535 deepseek read-only with 50 requested; turn counts to be recorded once wait returns. Lead 20/20 PASS. No gate, FACT_INDEX, or invariant change. Evidence _r305/EVIDENCE_R305.md.\n"),
    ("LEAD_LOCK", "lead/LEAD_LOCK", 137,
     "LOCK",
     "ZZZZA · R305 待续. 继续追 setter 0x7cf768 的实际进入机制：精确立即数装入/存储与同体间接分派已全 TSV 排除，剩余算术计算地址或 win-main 动态落点待查。描述符 +8 字段语义、0x7cfe1c 新描述符的下游消费者、0x7cfb13 第二路游标与 0xb78b8c/0xb78b90 成对关系继续静态字节核验；次优先门禁 C16/C16b 自然真实行、C11 十二永不 FAIL id、C20 realpath/inode，台账 F24/F29 精度审计与 F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估回填。\n"
     "ZZZZB · R305 静态本体收口. setter 0x7cf768 零直接 E8 调用、零 fall-through、零精确立即数装入或存储、零同体间接分派关联，H2；回调表注入假设对 setter 排除。0x7cfb13 中 ebx 源自 0xb78b98 表基经 edx 与 0xb78b8c 游标经 eax，按 0x14 步长推进；0x7cfbb4/0x7cfbd0 两处 cmp [ebx+8],0 过滤同一描述符，非零才进入 0x7cfbdb gate 与 0x7cfbdf 唯一 call，H1。free #1533/#1534、audit #1535 已派；主会话 20/20 PASS。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r305/EVIDENCE_R305.md。\n"),
    ("STATUS_BOARD.md", os.path.join(BASE, "STATUS_BOARD.md"), 0,
     "BOARD",
     "## 第 305 轮 · R305 静态本体：setter 间接进入普查 + 描述符 gate 数据流\n"
     "- 待答：0x7cf768 是否经间接调用从描述符表进入；0x7cfbdb 的 ebx 来源与 0x7cfbb4/0x7cfbd0 的 [ebx+8] 含义。H2/H1。\n"
     "- A：全 TSV 含 0x7cf768 立即数装入/存储 0 行、同体间接分派 0 关联、回调表存储 0；精确立即数路径整类排除，算术地址留待。\n"
     "- B：ebx 由 0xb78b98 经 edx（0x7cfb8f/0x7cfbc7）与 0xb78b8c 经 eax（0x7cfb63/68）派生，0x14 步长；两处 cmp [ebx+8],0 过滤同一描述符 +8 字段，非零才进入 gate 与 0x7cfbdf 唯一 call。\n"
     "- PE 锚点 0x7cf767=c3、0x7cf768=8b442404、0x7cfbdb=3bd8、0x7cfbdd=750e、0x7cfbdf=e838020000；call census 0x7cf768=0、0x7d0f45=3、0x7cfe1c=1。\n"
     "- free #1533/#1534（申请80）、audit #1535（申请50）已派，实际轮次待 wait 回收；主会话 20/20 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。开局看板 260 行，归档最早两段，追加后行数 <=300。证据 _r305/EVIDENCE_R305.md。\n"),
]

EXPECT = {
    "R14_COMMON.md": "32a813226ce121466443ea050dd5f0f219b36033ad3be1fda7e0c003ccde5126",
    "GOAL_THREE_TARGETS_20261018.md": "4348383128d5de0ce1ccca9d2f60c62366a477dccf6f85ad0db0363bcd395fd0",
    "LEAD_LOCK": "47b9313be190e8540c5362d72e0201eddc70e106fc67804e661dc2878816426c",
    "STATUS_BOARD.md": "1f664502f9eda490c70233353cc513e0d9cea16df71b3aaae388c1185ac41aff",
}

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    for name, path, cr_expected, tag, addition in SPEC:
        old = open(path, "rb").read()
        oldsha = sha(old)
        assert oldsha == EXPECT[name], (name, oldsha)
        assert old.count(b"\r") == cr_expected, (name, old.count(b"\r"))
        backup = os.path.join(BK, f"{name}.before_r305_{tag}_{TS}.bak")
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(old); f.flush(); os.fsync(f.fileno())
        assert sha(open(backup, "rb").read()) == oldsha
        new = old + addition.encode("utf-8")
        # single write
        with open(path, "wb") as f:
            f.write(new)
        got = open(path, "rb").read()
        assert sha(got) == sha(new)
        assert got.startswith(old)
        assert got.count(b"\r") == cr_expected, (name, got.count(b"\r"))
        assert b"`" not in addition.encode("utf-8")
        if name == "STATUS_BOARD.md":
            lines = got.count(b"\n")
            assert lines <= 300, lines
            print(name, "lines", lines)
        else:
            print(name, "newsha", sha(got), "CR", got.count(b"\r"))
    print("FOUR_PIECE_OK", TS)

if __name__ == "__main__":
    main()
