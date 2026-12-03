import os,hashlib
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def backup(path,tag):
    src=open(path,'rb').read(); old=sha(path)
    b=os.path.join(BASE,os.path.basename(path)+'.'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f:f.write(src)
    assert sha(b)==old,(path,'backup mismatch')
    return old,src
def append(path,tag,text,cr_expect):
    old,src=backup(path,tag)
    assert src.count(b'\r')==cr_expect,(path,src.count(b'\r'),cr_expect)
    assert b'`' not in text.encode('utf8'),('backtick in append',path)
    t=src.decode('utf8')
    if not t.endswith('\n'):t+='\n'
    t+=text
    with open(path,'wb') as f:f.write(t.encode('utf8'))
    back=open(path,'rb').read()
    assert back.count(b'\r')==cr_expect,(back.count(b'\r'),cr_expect)
    assert back.count(b'\n')>src.count(b'\n')
    print('%-50s %s -> %s CR=%d LF=%d->%d bytes=%d->%d'%(os.path.basename(path),old[:8],sha(path)[:8],back.count(b'\r'),src.count(b'\n'),back.count(b'\n'),len(src),len(back)))

COMMON='''
## 2.424 · R293BI/BJ 0xabfda0 元素间接分配器与 +0x28 写站点二次检索
- 开局两问：R297 留下 0x5d79d0 ff5204 call [edx+4] 间接分配目标未解析，且 0xabfda0 元素链未找到确定 +0x28 写。区分观察：若 edx 能绑定到具体 vtable 且槽 1 可命名则 H1；若 edx 全程寄存器派生、被调函数 +0x28 写不可回溯到元素指针则 H2。
- 结果 H2：函数 0x5d7589..0x5d7cc8 共 479 条指令、27 个直接 callee；0x5d79d0 前 edx 有 10 个 dest 定义（最后 0x5d79be 8b11 mov edx,[ecx]），无静态 vtable 绑定。四个候选 vtable 0x7e1668 CDFileClass / 0x7e16b0 CCFileClass / 0x7eed20 DynamicVectorClass<MultiplayerGameMode> / 0x7eed40 VectorClass<MultiplayerGameMode> 的 slot1 实测分别为 0x401940/0x401940/0x5d8550/0x5d8550，但均不能证明 0x5d79d0 运行期取其中之一。
- 新写站点：在直接 callee 中发现三条 +0x28 写，0x431bb2 885e28 mov byte ptr [esi+0x28],bl、0x52570c 895e28 mov dword ptr [esi+0x28],ebx、0x528d9a 88442428 mov byte ptr [esp+0x28],al；三处上下 25 条内均无 0xabfda0 容器引用，元素可追溯写仍为 0。三条只说明存在非元素 +0x28 写，不得计入 MultiplayerGameMode 字段。
- 正反控：正控 0x5d7b4d 8910 与 0x5d7c10 8954b004 命中；负控窗口 0x5ea0a7..0x5ea7e6 682 条、非栈 +0x28 写 0；读控 0x5d7a7e/0x5d7a85/0x5d5fe6 仍为读/比较。规则 D 主会话复算 D1..D6 全 PASS。审计卡 1330 只交付 PREFLIGHT 16 行（PARTIAL），五条 C1..C5 由主会话逐条复算：C1..C5 PASS，订正 R297 卡中 0x5d8719 字节串错误（实为 c746140a000000 = mov [esi+0x14],0xa，地址与容量值正确）。
- 子代理：#1329 hy4flash-free/exec 申请80轮，产物 _r293/r293bi/cardA/cardA.txt 与 summary.json；#1330 deepseek/audit 50轮上限，仅 PREFLIGHT，PARTIAL。无 OVERTIME 记录，未启动 gamemd.exe，无孤儿进程。运行期 edx 值、间接调用目标与虚表触发仍需 win-main。
'''

LEDGER='''
## §1477 · R293BI/BJ 0xabfda0 间接分配器 edx 绑定与 +0x28 写二次检索（H2 维持）
- R294-R297 遗留四轮证据此前未走四件套收口，本轮一并纳入：R295 证明 0x556520 为标量删除析构器（0x556523 c706a4d07e00 / 0x556529 e8d29ef3ff call 0x490400 / 0x556541 ret 4 / 直接调用者 0），真构造器 0x555da0 先 0x7e5358 后 0x7ed0a4；R296 复算 2385 条 +0x28 写 = 栈 2018 + 非栈 367，其中 16 条带缩放变址属数组元素偏移；R297 复算容器头引用 29/22/29/18=98 与七槽虚表零直接入边。
- 本轮追问：0x5d79d0 的间接调用目标与元素 +0x28 写能否静态定位。区分观察：edx 是否可绑定到具体 vtable，以及被调函数内 +0x28 写是否可回溯到 0xabfda0 元素指针。
- 功能边界 0x5d7589..0x5d7cc8 479 条指令含 27 个直接 callee；0x5d79d0 前 edx 十次 dest 定义（末次 0x5d79be mov edx,[ecx]），判定 REGISTER_DERIVED。四个候选 vtable slot1 值实测匹配 symbols.json 与 PE 原始字节，但不构成该间接调用的运行期绑定证据。
- 新发现三条 +0x28 写：0x431bb2 / 0x52570c / 0x528d9a；均无容器来源，元素可追溯写仍零。裁决 H2：当前静态不可证，不等于运行期不存在。
- 复算：规则 D D1..D6 全 PASS；审计 C1..C5 由主会话复算全 PASS，并订正 R297 卡 0x5d8719 字节串为 c746140a000000。子代理 #1329 申请80轮交付执行产物，#1330 审计仅 PREFLIGHT（PARTIAL）。未启动 gamemd.exe，无 detail 全段扫描，无孤儿。
'''

LOCK='''
**ZZ · R293BI/BJ 收口.** 四轮遗留 R294-R297 证据首次纳入四件套：R295 析构器 0x556520（ret 4、零直接调用者、vptr 0x7e5358 覆写）、R296 2385=2018 栈+367 非栈+16 缩放变址、R297 容器头 98 引用与七槽 0x7eed20 零直接入边。本轮追问 0x5d79d0 间接分配器 edx 与 +0x28 写：edx REGISTER_DERIVED（末次定义 0x5d79be mov edx,[ecx]），四候选 vtable slot1 实测 0x401940/0x401940/0x5d8550/0x5d8550 但无运行期绑定；三条新 +0x28 写 0x431bb2/0x52570c/0x528d9a 均无容器来源，元素可追溯写仍零，H2 维持。规则 D 六项复算 PASS，审计 C1..C5 PASS 并订正 0x5d8719 字节串 c746140a000000。#1329 hy4flash-free 申请80轮交付，#1330 deepseek 只 PREFLIGHT（PARTIAL）。运行期目标/触发留 win-main，F23/F35 禁止预估。

ZZ short: R293BI confirms the indirect allocator at 0x5d79d0 stays register-derived and finds three non-element +0x28 writes; container-traceable +0x28 writes remain zero. Evidence _r293/r293bi/cardA/cardA.txt and lead recalc.
'''

BOARD='''
## R293BI/BJ · 间接分配器 edx 绑定与 +0x28 写二次检索（R294-R297 遗留收口）
- 本轮把 R294-R297 四轮未收口证据首次写入四件套；R295 析构器 0x556520（ret 4、零直接调用者）、R296 2385=2018 栈+367 非栈、R297 容器头 98 引用与七槽零直接入边。
- 追问 0x5d79d0 call [edx+4]：函数 0x5d7589..0x5d7cc8 内 edx 十次 dest 定义，末次 0x5d79be mov edx,[ecx]，REGISTER_DERIVED；四候选 vtable slot1 实测匹配但不能证明运行期绑定。
- 新 +0x28 写三处 0x431bb2 / 0x52570c / 0x528d9a，均无容器来源；元素可追溯写仍零，H2 维持。规则 D D1..D6 PASS，审计 C1..C5 主会话复算 PASS；订正 R297 0x5d8719 字节串为 c746140a000000。
- 子代理 #1329 hy4flash-free 申请80轮、#1330 deepseek 审计 PARTIAL（仅 PREFLIGHT）。四件套 2.424/§1477/ZZ/本条；开局看板 260 行先归档最早两段降到 245 行，CR 1081/337/137/0/2952 全绿，无孤儿。
'''

append('lead/next_re_20261117_r14/R14_COMMON.md','r293bi_common',COMMON,1081)
append('lead/GOAL_THREE_TARGETS_20261018.md','r293bi_ledger',LEDGER,337)
append('lead/LEAD_LOCK','r293bi_lock',LOCK,137)
append('lead/next_re_20261117_r14/STATUS_BOARD.md','r293bi_board',BOARD,0)
b=open('lead/next_re_20261117_r14/STATUS_BOARD.md','rb').read()
print('FINAL BOARD CR',b.count(b'\r'),'LINES',b.count(b'\n'))
assert b.count(b'\r')==0 and b.count(b'\n')<=300
