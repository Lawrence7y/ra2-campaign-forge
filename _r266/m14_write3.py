import hashlib, os, time
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,tag):
    b=open(path,'rb').read()
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r266_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S')))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return dst,sha(b),b
def apply(path,new,exp_cr,tag):
    bk,o,b=backup(path,tag)
    assert b.count(b'\r')==exp_cr, b.count(b'\r')
    open(path,'wb').write(new)
    n=open(path,'rb').read(); assert n==new
    print('OK %-46s old %s/CR%d %dB -> new %s/CR%d %dB'%(os.path.basename(path),o[:12],b.count(b'\r'),len(b),sha(n)[:12],n.count(b'\r'),len(n)))

LED=os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')
S1363='''

## §1363 R266（2026-12-01）· 音频流三子缓冲对象（0x78 B）8 实例 + 9 槽索引表 0x87e73c..0x87e758 全解：0x87e73c 第二写点 0x406c4c、成对律只对 4 函数成立、0x4071b0 订正为 0x4072b0

**问题.** R265 待办②③：0x87e294 所指对象语义、0x87e1b8 是否为孤例。判别观察：H1 孤例（唯一构造 + 一处回填）vs H2 存在同构实例族并由绝对地址槽表索引，且槽序或等于地址序（数组下标）或与 ctor 顺序对齐（显式字段表）。

**结论.** ①0x401000 = **0x78 B 三子缓冲对象构造器**，子缓冲 +0x00/+0x28/+0x50 各 0x28 B；三块先 0x407100 初置（edx=0x4000/0x64/0x2000），再 0x4071a0 覆盖速率 (edx,1000,0)，+0x00 cap=0x4000 rate=0x10624d、+0x28 cap=0x64 rate=0x28f、+0x50 cap=0x2000 但 rate 参数取 0x4000 ⇒ rate=0x10624d（实测不对称）；尾 0x401066 再 0x407150 对 +0x00 置 cap=0x4000。②字段表：+0x00 标志 bit0 已初置 / bit1 待冲刷（置 0x4071e1、清 0x401170 and 0xfffffffd）、+0x04 读指针、+0x08 cap<<16、+0x0c rate=(cap_arg<<16)/ms、+0x10 ms=1000、+0x14 辅助、+0x18/+0x1c 时基低/高。③8 实例 0x87e2c0/0x87e4e0/0x87e578/0x87e450/0x87e340/0x87e6a0/0x87e5f8/0x87e3c0 全由 0x406b10 构造，形态 `mov ecx,imm` + 夹 10 B 槽写 + `call 0x401000`；严格相邻口径全文件 1 处、40 B 窗口 9 处与文本逐地址相等；0x406b10 唯一静态 e8 站点 0x52bbc7（函数 0x52bb95），析构侧 0x406d40 站点 0x6be0c6/0x6bec33。④9 槽表：8 条立即数写 + **1 条 a3 动态写 0x406c4c**（eax=[[0x87e728]+0x68]）⇒ 0x87e73c 两写点、合计 9 个（推翻「8 槽各 1 写点」）。⑤slot→obj 0:0x87e2c0 1:0x87e578 2:0x87e4e0 3:0x87e450 4:0x87e340 5:0x87e5f8 6:0x87e6a0 7:0x87e3c0，恒等 0/8，与 ctor 顺序严格对齐，相对地址序只差两对交换。⑥W/R：9W/83R、26 消费函数；8 槽全表循环仅 0x406b10 / 0x4095b0 / 0x40a9a0 三个。⑦成对律收窄：{(3,7):1,(5,7):6,(2,6):1,(1,5):2}，gap4 仅 4、gap2 有 6 ⇒ 「i 与 i+4 成对」不可推广。⑧三流：Music Stream(0x844750)→idx2/idx6、EVA(0x84667c)→idx1/idx5、Taunt(0x846688)→idx1/idx5；helper 落地字段 +0x94 与 +0x9c（全 .text 161 / 145 处，非专属）。⑨两处 R265 订正：0x4071b0 不是函数入口（真入口 0x4072b0，唯一调用点 0x683ebc）；「环形日志对象」改称「三子缓冲计时统计对象」。⑩c7 05 与 a3 站点与文本对称差 0。

**反控.** (a) 槽 dst +0x1000 负控**得 3 非 0**（该处是另一张真实全局表 0x40c7bd 装 0x7e18bc、0x40c7e8 装 0x7e18dc），按实测登记为不成立；+0x2000 负控 0。(b) 对象 imm +0x1000 与 call 目标 0x401001 负控各 0。(c) 随机 200 伪槽 c7 05 命中 0。(d) 0x78 尺寸在 9 个间隙（最小 0x80）全部相容，但 0x7c/0x80 同分 9/10，故 0x78 只是相容解非唯一解，已写进 limitations。

**审计.** #885 deepseek / role=audit / 23 轮 / 11.83 分 / OVERTIME（预算 3'）/ 报告 _r266/AUDIT_REPORT.md；三项复算中项 2 与主会话预期**不一致**（0x87e73c 第二写点 0x406c4c），主会话原始字节复算采纳并改写结论；项 1（8 个构造点 + 0x87e1b8 在 0x403efb）与项 3（0x401170 位移 {0,0x50,0x28}、掩码 0xfffffffd、与 0x407100 不同批）均为一致。

**子代理.** #883 hy4 免费 / exec / 报告 _r266/work_A/REPORT.md（493 行 census，8 个 ctor 站点与主会话一致，槽序 0,4,7,3,2,1,5,6 与主会话逆映射一致）；#884 hy4 免费 / exec / 报告 _r266/work_B/REPORT.md（严格口径 1 处、放宽 7..14 B 得 8 组、c7/a3 对称差 0）；#885 deepseek / audit。并发峰值 2 + 1 ≤ MAX_SUBAGENTS。

**未取得.** 实例自身无独立消费者；idx0 内容静态不可唯一；三流槽绑定未做运行期回读；+0x50 rate/cap 不对称的业务含义；子缓冲是否为环形未证。
'''
old=open(LED,'rb').read()
assert old.count(b'\r')==337, old.count(b'\r')
apply(LED, old+S1363.encode('utf-8'), 337, 's1363')

LL=os.path.join(ROOT,'lead','LEAD_LOCK')
RC='''

## RC · R17 第 266 轮（2026-12-01）· 音频流三子缓冲对象（0x78 B）8 实例 + 9 槽索引表全解：0x401000 构造 3×0x28 B 子缓冲（+0/+0x28/+0x50、cap 0x4000/0x64/0x2000、rate (cap<<16)/1000）、0x406b10 构造 8 实例（严格相邻口径 1 处 / 40 B 窗口 9 处，双实现与文本逐地址相等）、9 槽写点（8 立即数 + **1 条 a3 动态 0x406c4c**，推翻「各 1 写点」）、slot→obj 非恒等但与 ctor 顺序对齐、9W/83R/26 消费函数/3 个全表循环、成对律仅 4 函数成立、三流 Music/EVA/Taunt → (2,6)/(1,5)/(1,5)、helper 落 +0x94 与 +0x9c、0x4071b0 订正为 0x4072b0、审计 #885 三复算其中 1 项不一致已采纳
'''
old=open(LL,'rb').read()
assert old.count(b'\r')==137, old.count(b'\r')
apply(LL, old+RC.encode('utf-8'), 137, 'rc')
