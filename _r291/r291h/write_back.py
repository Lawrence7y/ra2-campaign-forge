import os, hashlib, time, sys
B='/home/t628/projects/ra2-campaign-forge/'
D=B+'lead/next_re_20261117_r14/'
BK=D+'R17_LEAD_BASELINE/'
LEDGER=B+'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=B+'lead/LEAD_LOCK'
STAMP=time.strftime('%Y%m%d%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,tag):
    bp=BK+'r291h_'+tag+'.'+STAMP+'.bak'
    fd=os.open(bp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.close(fd)
    print('BACKUP',bp)
    return bp
def replace(path,old,new,expect_cr,tag):
    b=open(path,'rb').read(); ocr=b.count(b'\r')
    assert ocr==expect_cr,(path,'cr',ocr,expect_cr)
    oldb=old.encode('utf-8'); newb=new.encode('utf-8')
    assert b.endswith(oldb),(path,'tail mismatch')
    assert oldb.count(b'\r')==0 and newb.count(b'\r')==0
    ob=sha(b)
    backup(path,tag)
    nb=b[:-len(oldb)]+newb
    assert nb.count(b'\r')==expect_cr
    open(path,'wb').write(nb)
    rb=open(path,'rb').read(); assert sha(rb)==sha(nb) and rb.count(b'\r')==expect_cr
    print('WRITE_OK',path,'old',ob[:16],'new',sha(rb)[:16],'cr',rb.count(b'\r'),'lines',len(rb.splitlines()))

# R14_COMMON §2.377
r14_tail=open(D+'R14_COMMON.md','rb').read().splitlines(keepends=True)[-1].decode('utf-8')
r14_new='''## 2.377（R291H · 第 291 轮第二次静态本体推进）

承 R291G 的 +0x28 写入闭合，本轮问两件事：六工厂传入共享基类的第 4 栈参数来自何处；0xabfd70/0xabfdb0 由谁写入。实测六工厂体内直接 call 0x5d5b60 为 0 条，全库 7 条调用点全在构造函数体内（0x5c0df3/0x5c6173/0x5ca653/0x5cb3c3/0x5c5d03/0x5c1494/0x5c9403），第 7 条 0x5c9403 安装虚表 0x7ee5f4，RTTI 归属未核验。共享基类 0x5d5b60 的 +0x28 写 0x5d5bba mov [esi+0x28],edx，edx 来自 0x5d5bad mov edx,[esp+0x94]；按 sub esp,0x6c + 4 保存寄存器 + 1 push 的栈深推算为入口 +0x10 第 4 参数，原始 7 字节 895628e8ceea1d。七构造第 4 参数源均为入口实参寄存器（前五 eax←[esp+0x14]、第六 edx←[esp+0xc]、第七同构），无栈局部/全局/常量；C++ 类型仍不可静态确定。0xabfd70 引用 33 条（17 写）、0xabfdb0 引用 29 条（17 写或增），错位地址 0xabfd71/0xabfdb1 均 0 命中；0x5d7ce0 自身 0x5d7cfd 写 0xabfd70、0x5d7d1a 读 0xabfdb0 作循环边界，故 H1 成立：两全局为同一初始化流程内部状态。订正 0xabfdb0 为标量计数而非向量：0x5d7c14 inc dword ptr [0xabfdb0]，元素数组来自 0x5d7d22 call 0x5d5ac0 返回对象 +4。卡 1136/1137 hy4flash-free/exec 实跑 19/18 轮交付 cardA.py/cardA.txt 与 cardB.py/cardB.txt；主会话 lead_recalc.py 62/62 PASS。证据 _r291/r291h/EVIDENCE_R291H.md。未取得：第 7 构造 RTTI 归属、第 4 参数 C++ 类型、运行期值、其余写入方语义。
'''
r14_new=r14_tail+r14_new
replace(D+'R14_COMMON.md',r14_tail,r14_new,1081,'R14_COMMON')

# LEDGER §1430
led_tail=open(LEDGER,'rb').read().splitlines(keepends=True)[-1].decode('utf-8')
led_new='''## §1430（R291H · 第 291 轮第二次静态本体推进）

开局问题：共享基类 +0x28 的参数来源与 0xabfd70/0xabfdb0 的写入方。实测六工厂直接 call 0x5d5b60 为 0，全库 7 条均在构造体内；新增第 7 构造 0x5c9403/虚表 0x7ee5f4（RTTI 未核验）。0x5d5bba 的 edx 源 [esp+0x94] 经栈深推算为入口 +0x10 第 4 参数，原始字节 895628e8ceea1d；七构造该参数均为入口实参，静态类型未定。0xabfd70 33 引用/0xabfdb0 29 引用，0x5d7ce0 自写自读（0x5d7cfd/0x5d7d1a），H1 成立；0xabfdb0 由 0x5d7c14 inc 证明为标量计数，元素数组经 0x5d5ac0 返回对象 +4。主会话 62/62 PASS；卡 1136/1137 hy4 19/18 轮交付。证据 _r291/r291h/EVIDENCE_R291H.md。未取得：第 7 构造 RTTI、参数 C++ 类型、运行期值、0xabfd70 其余写入方语义。
'''
led_new=led_tail+led_new
replace(LEDGER,led_tail,led_new,337,'LEDGER')

# LOCK TQ
lock_tail=open(LOCK,'rb').read().splitlines(keepends=True)[-1].decode('utf-8')
lock_new='''
**TQ · R291 第 291 轮（2026-12-02）· 七构造路径 + 0xabfd70/0xabfdb0 写入方**

**A 问题.** 承 +0x28 写入闭合，问工厂第 4 栈参数来源与两全局写入方。卡面前提部分证伪：六工厂体内直接 call 0x5d5b60 为 0，全库 7 条均在构造体内。

**B 站点.** 0x5d5bba mov [esi+0x28],edx 源 [esp+0x94] 经栈深推算为入口 +0x10；原始 7 字节 895628e8ceea1d。第 7 构造 0x5c9403 装虚表 0x7ee5f4，RTTI 未核验。七构造第 4 参数均为入口实参，C++ 类型未定。

**C 全局.** 0xabfd70 33 引用（17 写）、0xabfdb0 29 引用（17 写或增），错位 0；0x5d7ce0 自写自读（0x5d7cfd/0x5d7d1a），H1 成立。0xabfdb0 由 0x5d7c14 inc 证明为标量计数而非向量，元素数组来自 0x5d5ac0 对象 +4。

**D 边界.** 卡 1136/1137 hy4 19/18 轮交付 cardA/cardB；主会话 lead_recalc.txt 62/62 PASS。证据 _r291/r291h/EVIDENCE_R291H.md。未取得：第 7 构造 RTTI、参数类型、运行期值、其余写入方语义。
'''
lock_new=lock_tail+lock_new
replace(LOCK,lock_tail,lock_new,137,'LEAD_LOCK')

# BOARD append new R291H record (board already 229 lines after archive)
board=D+'STATUS_BOARD.md'
b=open(board,'rb').read()
assert b.count(b'\r')==0 and len(b.splitlines())==229
add='''## R291H（2026-12-02）· 七构造路径 + 共享基类 +0x28 入口参数栈深 + 0xabfd70/0xabfdb0 自写自读
- 开局问题：工厂第 4 栈参数来源与两全局写入方；判据为工厂体内直接调用、栈深推算、全文本引用与错位地址。
- 卡面前提证伪：六工厂体内直接 call 0x5d5b60 为 0；全库 7 条全在构造体内：0x5c0df3/0x5c6173/0x5ca653/0x5cb3c3/0x5c5d03/0x5c1494/0x5c9403；第 7 构造 0x5c9403 装虚表 0x7ee5f4（RTTI 未核验）。
- +0x28 源链：0x5d5bba mov [esi+0x28],edx；0x5d5bad mov edx,[esp+0x94]；按 sub esp,0x6c + 4 保存寄存器 + 1 push 栈深推算为入口 +0x10（第 4 栈参数）；原始 7 字节 895628e8ceea1d。七构造该参数均为入口实参，无栈局部/全局/常量，C++ 类型未定。
- 全局：0xabfd70 33 引用（17 写）、0xabfdb0 29 引用（17 写或增），错位 0xabfd71/0xabfdb1 零命中；0x5d7ce0 自写 0x5d7cfd 自读 0x5d7d1a，H1 成立；订正 0xabfdb0 为标量计数（0x5d7c14 inc dword ptr），元素数组来自 0x5d5ac0 对象 +4。
- 子代理：卡 1136/1137 hy4flash-free/exec 实跑 19/18 轮交付 cardA.py/cardA.txt（438 行）与 cardB.py/cardB.txt（397 行）；主会话 lead_recalc.py 62/62 PASS。证据 _r291/r291h/EVIDENCE_R291H.md。
- 未取得：第 7 构造 RTTI 归属、第 4 参数 C++ 类型、运行期值、0xabfd70 其余写入方语义。
'''
assert b.endswith(b'\n')
backup(board,'STATUS_BOARD')
nb=b+add.encode('utf-8')
assert nb.count(b'\r')==0 and len(nb.splitlines())<=300
open(board,'wb').write(nb)
rb=open(board,'rb').read(); assert rb==nb and rb.count(b'\r')==0
print('BOARD_OK lines',len(rb.splitlines()),'sha',sha(rb)[:16])
