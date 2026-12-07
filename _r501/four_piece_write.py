#!/usr/bin/env python3
"""R501 四件套追加：wx 独占备份 -> sha256/CR 断言 -> 一次性写入 -> 回读校验。"""
import hashlib, os, sys, datetime

ROOT = "/home/t628/projects/ra2-campaign-forge"
R14 = ROOT + "/lead/next_re_20261117_r14/R14_COMMON.md"
LED = ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md"
LOCK = ROOT + "/lead/LEAD_LOCK"
BOARD = ROOT + "/lead/next_re_20261117_r14/STATUS_BOARD.md"
ARCH = ROOT + "/lead/next_re_20261117_r14/BOARD_ARCHIVE.md"
BAKDIR = ROOT + "/lead/next_re_20261117_r14/R17_LEAD_BASELINE"

EXPECT = {R14:(1081,1000000), LED:(337,1000000), LOCK:(137,1000000), BOARD:(0,300), ARCH:(2952,1000000)}

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b"\r")

ADD = {}

ADD[R14] = """
## 2.789 R17 第 501 轮静态主攻（2026-12-07）
- 两张 HY4-free 执行卡：2647（请80/实28轮5.07分 succeeded）A、2648（请80/实41轮17.58分 succeeded，OVERTIME）B；产物在 _r501/cardA/ 与 _r501/cardB/ 四件套。
- A 卡：0x4af277 前末次写 ecx 是 0x4af26e 8b4c2414 mov ecx,[esp+0.14]，链条长 1，属调用者提供的对象指针栈槽；0x4af27b ff 10 call [eax] 为经典虚调用；0x4af292 c2 38 00 ret imm16。判 H3 参数透传为主，H1 栈对象/H2 当前函数内堆分配均未支持，H4 运行期 this 类型留 win-main。
- 主会话纠偏 A 卡两处统计口径：E8→0x4aed70 入站 A 卡报 9（前 7 个 64KB chunk 截断），全段 lite 真值 104、纯字节上界 166；调用者 ecx 从全局槽 0x887314（8b 0d 14 73 88 00）加载的站点 A 卡报 3 处，主会话独立复算为 9 站点中 6 处，全段该槽引用 273 次，判为 this 指针高频来源。
- B 卡：0x822cf2 字面 41 处，正确边界分类 8 读 33 写（r500_recompute 三项全 True）；写立即数仅 0/1（imm:0=10、imm:1=16）、寄存器写 al/bl，布尔标志语义；写宿主 12 个、读-改-写配对 6 组；与 0x822cf1 四处 A0 宿主函数集合间 E8/Jcc 直接边 0，判 H2 独立标志，H1 单状态机不成立（写宿主 12 个分散）。
- 主会话独立复算：纯字节模式 8 读 33 写合计 41 精确复现 R500；_r501/main_recompute_A.json、recheck_e8_A.json、recheck_ecx_A.json、main_recompute_B_final.json 核心结论 PASS；口径差异（lite 边界/字节模式、chunk 截断）已注明，不影响 H1/H2/H3 判定。
"""

ADD[LED] = """
## §1835 R17 第 501 轮（2026-12-07）
- task 2647（HY4-free，请80/实28轮5.07分 succeeded）交付 _r501/cardA/ 四件套；task 2648（HY4-free，请80/实41轮17.58分 succeeded，OVERTIME）交付 _r501/cardB/ 四件套。
- 主会话独立复算：main_recompute_A PASS；recheck_e8_A 定案全段 lite 104（A 卡 9 为截断伪影）；recheck_ecx_A 定案 9 站点中 6 处 ecx 来自全局槽 0x887314；main_recompute_B_final 纯字节 8 读 33 写/41 复现 R500、核心结论稳定。
- 静态数字：0x4af26e mov ecx,[esp+0.14] → 0x4af277 mov eax,[ecx] → 0x4af27b ff 10 call [eax]；0x4af292 ret imm16 0x38；E8→0x4aed70 全段 lite 104/纯字节 166；0x887314 全段 disp32 引用 273；0x822cf2 字节模式 41、写宿主 12、读-改-写 6、与 0x822cf1 直接边 0、写立即数仅 0/1。
"""

ADD[LOCK] = """
## AEL · R17 第 501 轮（2026-12-07）· call [eax] 的 ecx 上游全局槽 0x887314 与 0x822cf2 独立标志复证
- 基准：R14 §2.788 / 台账 §1834 / AEK 轮号基准 / 看板 258 行；CR 1081/337/137/0/2952。
- 交付：HY4-free 2647 A（请80/实28轮5.07分 succeeded）与 2648 B（请80/实41轮17.58分 succeeded，OVERTIME），产物 _r501/cardA/ 与 _r501/cardB/ 四件套。
- A 卡：0x4af27b call [eax] 的 ecx 末次定义为 0x4af26e mov ecx,[esp+0.14]（调用者栈槽），判 H3 参数透传；9 个 E8 入站中 3 处 ecx 装载全局槽 0x887314。主会话复算纠偏：E8 全段 lite 真值 104（A 卡 9 为前 7 chunk 截断），0x887314 加载站点实为 6 处、全段引用 273 次，为 this 指针高频来源。
- B 卡：0x822cf2 字面 41 处、正确边界 8 读 33 写，写立即数仅 0/1，写宿主 12、RMW 6 组；与 0x822cf1 宿主直接边 0，判 H2 独立标志。主会话纯字节法 8 读 33 写/41 复现 R500。
- 主会话复算：main_recompute_A、recheck_e8_A、recheck_ecx_A、main_recompute_B_final 核心结论 PASS，统计口径差异已注明。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
"""

ADD[BOARD] = """
## R501（2026-12-07）静态主攻：call [eax] 的 ecx 上游 0x887314 与 0x822cf2 独立标志复证
- 2647 A（HY4-free，请80/实28轮5.07分 succeeded）：_r501/cardA/ 四件套；2648 B（HY4-free，请80/实41轮17.58分 succeeded，OVERTIME）：_r501/cardB/ 四件套。
- 主会话 main_recompute_A PASS、recheck_e8_A 定案全段 lite 104（A 卡 9 为 chunk 截断）、recheck_ecx_A 定案 9 站点中 6 处 ecx 来自全局槽 0x887314（全段引用 273）、main_recompute_B_final 纯字节 8 读 33 写/41 复现 R500。
- A：0x4af26e mov ecx,[esp+0.14] → 0x4af277 mov eax,[ecx] → 0x4af27b ff 10 call [eax]，H3 参数透传；B：0x822cf2 写立即数仅 0/1、写宿主 12、RMW 6、与 0x822cf1 直接边 0，H2 独立标志。
- 看板 258 行低于 260，未归档；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
"""

def append_one(path, text):
    old = open(path, "rb").read()
    old_sha, old_cr = sha(old), cr(old)
    exp_cr, max_lines = EXPECT[path]
    assert old_cr == exp_cr, f"CR mismatch {path}: {old_cr} != {exp_cr}"
    if path == BOARD:
        lines = old.count(b"\n")
        assert lines < 260, f"BOARD needs archive first: {lines} >= 260"
        assert lines + text.count("\n") <= 300, "BOARD would exceed 300"
    ts = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
    tag = os.path.basename(path) or "LOCK"
    bak = f"{BAKDIR}/{ts}_R501_{tag}_{old_sha[:12]}.bak"
    with open(bak, "xb") as f:
        f.write(old)
    new = old + text.encode("utf-8")
    with open(path, "wb") as f:
        f.write(new)
    back = open(path, "rb").read()
    assert sha(back) == sha(new), f"writeback sha mismatch {path}"
    assert cr(back) == exp_cr, f"writeback CR mismatch {path}"
    return {"path": path, "old_sha": old_sha, "new_sha": sha(back), "old_cr": old_cr,
            "new_cr": cr(back), "old_lines": old.count(b"\n"),
            "new_lines": back.count(b"\n"), "backup": bak, "ok": True}

if __name__ == "__main__":
    out = []
    for p in (R14, LED, LOCK, BOARD):
        out.append(append_one(p, ADD[p]))
    import json
    json.dump(out, open(ROOT + "/_r501/four_piece_write.json", "w"), indent=2)
    print(json.dumps(out, indent=2))
