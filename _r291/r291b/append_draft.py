import os, sys, hashlib, datetime

ROOT = '/home/t628/projects/ra2-campaign-forge'
BAKDIR = os.path.join(ROOT, 'R17_LEAD_BASELINE')

# 目标文件：相对 ROOT。期望旧 sha(8) 与旧 CR
TARGETS = [
    ('R14',      'lead/next_re_20261117_r14/R14_COMMON.md',                 'ceefeaff', 1081),
    ('LEDGER',   'lead/GOAL_THREE_TARGETS_20261018.md',                     'bf886cd5', 337),
    ('LEAD_LOCK','lead/LEAD_LOCK',                                          '4a028559', 137),
    ('BOARD',    'lead/next_re_20261117_r14/STATUS_BOARD.md',               '3a463fbd', 0),
]

R14_TEXT = (
"\n## 2.368 R291B 静态本体：0x5d79d0 call [edx+4] 来源回溯与 slot1 定名 operator==\n"
"\n"
"卡1108 hy4flash-free/exec 14/80 轮裁决 H2：edx 静态不可收敛到唯一虚表对象，[edx+4] 不可解析为唯一函数地址。0x5d79d0 所在函数入口 0x5d7590，首个 ret 0x5d7cc8，472 条指令；operand-first 口径 edx 写 18 条（卡口径 10），call 前最后一条写 0x5d79be 8b11 mov edx,[ecx] 源为运行期 ecx 解引用，0x5d7bbd 8b15a0fdab00 mov edx,[0xabfda0] 为全局对象加载；18 条中无 lea/mov edx,[虚表立即数]，vtable-zone 计数 0。主会话额外发现函数内 0x5d79f5/0x5d7a20 有 mov edi,0x7eed20，虚表指针入 edi 而非 edx，二者不同源。全语料 0x7eed20 引用 13、0x7eed24 为 0、0x7eed21/0x7eed23 各 0；85 个直接 call 目标无一含 ff5204/ff5104/ff5004。\n"
"\n"
"卡1109 hy4flash-free/exec 14/80 轮裁决 H2 但产出正向新事实：虚表 0x7eed20 的 +4 槽 0x5d8550 定名为两个 DynamicVectorClass 对象的相等比较 operator==（ret 4 stdcall）。函数体 0x5d8550 有两个 ret：0x5d8583 true 出口与 0x5d858b false 出口；首个 ret 定界漏 false 分支 0x5d8586..0x5d858b（审计 P4 口径差异，不影响语义）。关键指令 0x5d8552 mov esi,[ecx+8] / 0x5d855a cmp esi,[edi+8] 比 Count，0x5d8565/0x5d8568 取双方 Items，0x5d856b sub ecx,eax 求字节跨度，0x5d856d/0x5d856f 逐元素取 4 字节，0x5d8572 cmp edi,ebx 逐元素比较，0x5d8580 mov al,1 / 0x5d8588 xor al,al。直接 call 0、间接 call 0、+0x28 访问 0、allocator 集合命中 0、symbols.json 无 new/alloc/malloc 命名；与 0x5d79d0 所在函数前缀 LCS/min=0.1538，非同一实现。这是 R297 以来七槽函数首次确定的函数体语义，独立排除 slot1 是元素工厂/分配器的候选。\n"
"\n"
"主会话复算语料 sha 3677ef4c（1392706 行）、gamemd.exe sha 73201cc0、symbols.json sha 4446f4f6；PE 小窗口 0x5d79d0 ff5204 / 0x5d8550 53568b710857 / 0x5d8900 568bf18b4604 / 虚表 0x7eed1c 全槽逐条一致，未开整段 detail。证据 _r291/r291b/EVIDENCE_R291B.md。\n"
)

LEDGER_TEXT = (
"\n## §1421 · R291B call [edx+4] 来源 H2 与 slot1 operator== 定名\n"
"\n"
"卡1108/1109 两张独立证据线：A 从调用者回溯 edx，B 从被调函数体正向取证。A 裁决 H2：0x5d79d0 的 edx 无静态虚表立即数赋值，call 前最后写来自 0x5d79be mov edx,[ecx] 运行期解引用，[edx+4] 不可解析为唯一函数；已排除函数内虚表直赋 edx 的解释，仍缺 ecx 对象身份或跨函数传播证据。B 裁决 H2 但定名 slot1 0x5d8550 为 DynamicVectorClass 相等比较 operator==，非分配器/工厂，函数体无 call、无 +0x28、无 allocator 命中。两卡交叉一致：间接调用目标既不能从 edx 静态收敛，也不能从 slot1 定性为工厂。主会话复算 edx 写口径订正为 18、函数边界 0x5d7590/472、B 卡首个 ret 漏 false 分支 0x5d8586..0x5d858b，均不影响裁决。仍在追：+0x28 写站点、31 调用者子系统名；下轮静态追 0x7ca090/allocator thunk 调用图或转 win-main 动态。\n"
)

LEADLOCK_TEXT = (
"\n**YY · R291B 收口.** 静态本体：0x5d79d0 call [edx+4] 来源 H2（edx 静态不可收敛，call 前最后写 0x5d79be mov edx,[ecx] 运行期解引用，无虚表立即数赋 edx；函数内 mov edi,0x7eed20 与 edx 不同源）；[edx+4] 不可解析为唯一函数。虚表 0x7eed20 slot1 0x5d8550 定名 DynamicVectorClass 相等比较 operator==（ret 4，两个 ret 出口 0x5d8583/0x5d858b，无 call/无 +0x28/无 allocator 命中），R297 以来七槽首次确定函数体语义，独立排除 slot1 是元素工厂。卡1108/1109 各 14/80 轮无 OVERTIME，审计卡1110 回收中须主会话复算。主会话复算订正：edx 写 18（卡 10）、函数边界 0x5d7590/472（卡 0x5d7589/479）、B 卡首 ret 漏 false 分支，均不影响裁决。未取得：+0x28 写站点、31 调用者子系统名、间接调用目标。\n"
)

BOARD_TEXT = (
"\n## R298 (2026-12-02) · 静态本体：call [edx+4] 来源 H2 与 slot1 定名 operator==\n"
"\n"
"卡1108 hy4flash-free/exec 14/80 轮、卡1109 hy4flash-free/exec 14/80 轮均无 OVERTIME，卡1110 deepseek/audit 回收中。0x5d79d0 的 edx 静态不可收敛到唯一虚表对象，[edx+4] 不可解析为唯一函数（已排除函数内虚表直赋 edx，函数内 mov edi,0x7eed20 与 edx 不同源）。虚表 0x7eed20 slot1 0x5d8550 定名为 DynamicVectorClass 相等比较 operator==（ret 4，两 ret 出口，无 call/无 +0x28/无 allocator 命中），R297 以来七槽首次确定函数体语义，独立排除 slot1 是元素工厂。主会话复算语料 3677ef4c/exe 73201cc0/sym 4446f4f6，PE 小窗口逐条一致，订正 edx 写口径 18、函数边界 0x5d7590/472、B 卡首 ret 漏 false 分支，均不影响裁决。证据 _r291/r291b/EVIDENCE_R291B.md。未取得：+0x28 写站点、间接调用目标、31 调用者子系统名。\n"
)

def sha8(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()[:8]

def main():
    stamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    texts={'R14':R14_TEXT,'LEDGER':LEDGER_TEXT,'LEAD_LOCK':LEADLOCK_TEXT,'BOARD':BOARD_TEXT}
    # 一次性预检所有目标
    for tag,rel,exp_sha,exp_cr in TARGETS:
        p=os.path.join(ROOT,rel)
        b=open(p,'rb').read()
        assert hashlib.sha256(b).hexdigest()[:8]==exp_sha, (tag,'sha mismatch',sha8(p))
        assert b.count(b'\r')==exp_cr, (tag,'CR mismatch',b.count(b'\r'))
    # 备份 + 写入
    for tag,rel,exp_sha,exp_cr in TARGETS:
        p=os.path.join(ROOT,rel)
        b0=open(p,'rb').read()
        bak=os.path.join(BAKDIR, '%s.before_r291b_%s_%s.bak'%(tag,stamp,exp_sha))
        with open(bak,'xb') as f: f.write(b0)
        add=texts[tag].encode('utf-8')
        assert b'\r' not in add, (tag,'append has CR')
        with open(p,'ab') as f: f.write(add)
        b1=open(p,'rb').read()
        assert b1[:len(b0)]==b0, (tag,'prefix changed')
        assert b1.count(b'\r')==exp_cr, (tag,'CR changed after write',b1.count(b'\r'))
        assert b1.endswith(add), (tag,'append not at end')
        print('%s OK old_sha=%s new_sha=%s CR=%d LF=%d bak=%s'%(
            tag,exp_sha,sha8(p),b1.count(b'\r'),b1.count(b'\n'),os.path.basename(bak)))

if __name__=='__main__':
    main()
