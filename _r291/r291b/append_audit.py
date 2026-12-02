import os, hashlib, datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
BAKDIR=os.path.join(ROOT,'R17_LEAD_BASELINE')
TARGETS=[
 ('R14','lead/next_re_20261117_r14/R14_COMMON.md','f1295b7e',1081),
 ('LEDGER','lead/GOAL_THREE_TARGETS_20261018.md','b2b5cded',337),
 ('LEAD_LOCK','lead/LEAD_LOCK','48b4ce3e',137),
 ('BOARD','lead/next_re_20261117_r14/STATUS_BOARD.md','17ce7b2d',0),
]
R14=(
"\n**R291B 审计补订.** 卡1110 deepseek/audit 20/50 轮（13.87 分 [OVERTIME]，结果于 P6 截断），主会话复算采纳四点：① A 卡 T5 edxwrites 列为文本含 edx 计数而非写入数（0x52ace0=14 文本/1 实际写、0x5256f0=12/6），不影响 T2 主函数结论；② A 卡 T3 把内存操作数当寄存器名匹配致 depth1 假失败，主会话补证 ecx 来自 0x5d79b5 mov ecx,[esp+0x78]，栈槽由 0x5d786c push edx 写，edx 来自 0x5d7864 lea edx,[esp+0x58]，栈临时对象 0x5d786d call 0x7b5230 构造、vptr 由被调方写，H2 理由更精确；③ B 卡函数真实边界 0x5d8550..0x5d858b 共 31 条（非 26 条），内容未丢；④ LCS 匹配的 4 token 全是固定序言/清零样板，0.1538 不构成相似证据，但 slot1 非工厂由无 call/无 allocator/无 +0x28 独立成立。P6..P8 截断未交付，以主会话复算为准。\n"
)
LEDGER=(
"\n**R291B 审计补订.** 卡1110 deepseek/audit 20/50 轮 [OVERTIME]，结果 P6 截断。主会话复算采纳：A 卡 T5 edxwrites 指标口径错（文本含 edx 非实际写），A 卡 T3 传播算法把内存操作数当寄存器名致假失败但可补证栈槽链（0x5d79b5 / 0x5d786c / 0x5d7864 / 0x5d786d call 0x7b5230）；B 卡函数边界实为 31 条、LCS 匹配全为固定序言样板。四点均强化 H2 与 operator== 定名，不改裁决。\n"
)
LOCK=(
"\n**ZZ 补订.** 审计卡1110 deepseek 20/50 轮 [OVERTIME] P6 截断，主会话逐条复算采纳：A 卡 T5 edxwrites 指标口径错、T3 栈槽链假失败可补证（ecx 来自 0x5d79b5，栈对象由 0x5d786d call 0x7b5230 构造）、B 卡边界 31 条、LCS 匹配为固定序言样板。裁决 H2 与 slot1 operator== 不变。\n"
)
BOARD=(
"\n补订：卡1110 deepseek/audit 20/50 轮 [OVERTIME] P6 截断，主会话复算采纳四点（A卡T5指标口径、T3栈槽链假失败可补证、B卡边界31条、LCS为固定序言样板），H2 与 operator== 裁决不变；证据 _r291/r291b/EVIDENCE_R291B.md 已补订。\n"
)
def sha8(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()[:8]
def main():
    stamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    texts={'R14':R14,'LEDGER':LEDGER,'LEAD_LOCK':LOCK,'BOARD':BOARD}
    for tag,rel,exp,cr in TARGETS:
        b=open(os.path.join(ROOT,rel),'rb').read()
        assert hashlib.sha256(b).hexdigest()[:8]==exp,(tag,'sha',sha8(os.path.join(ROOT,rel)))
        assert b.count(b'\r')==cr,(tag,'CR',b.count(b'\r'))
    for tag,rel,exp,cr in TARGETS:
        p=os.path.join(ROOT,rel); b0=open(p,'rb').read()
        bak=os.path.join(BAKDIR,'%s.before_r291b_audit_%s_%s.bak'%(tag,stamp,exp))
        with open(bak,'xb') as f: f.write(b0)
        add=texts[tag].encode('utf-8')
        assert b'\r' not in add
        with open(p,'ab') as f: f.write(add)
        b1=open(p,'rb').read()
        assert b1[:len(b0)]==b0 and b1.endswith(add) and b1.count(b'\r')==cr
        print('%s OK new_sha=%s CR=%d LF=%d bak=%s'%(tag,sha8(p),b1.count(b'\r'),b1.count(b'\n'),os.path.basename(bak)))
main()
