import csv, io, hashlib, os, sys
TIER='lead/next_re_20261117_r14'
SRC=os.path.join(TIER,'R17_R131_FACTINDEX_V631','FACT_INDEX.tsv')
DSTDIR=os.path.join(TIER,'R17_R131_FACTINDEX_V632')
DST=os.path.join(DSTDIR,'FACT_INDEX.tsv')
raw=open(SRC,'rb').read()
assert hashlib.sha256(raw).hexdigest()=='d45f5b1a48787803c6559d182bb7905fe2a434e3141227d48dfc4a430c690dc5','V631 sha mismatch'
assert raw.count(b'\r')==0
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t'))
assert len(rows)==63 and all(len(r)==5 for r in rows)
hdr,data=rows[0],rows[1:]
idx={r[0]:i for i,r in enumerate(data)}
i58=idx['F58']
f=data[i58]
assert f[2]=='[已证]'
STMT_ADD=(
 '**R266·音频流环形缓冲 8 实例 + 9 槽索引表（0x87e73c..0x87e758）全解**：'
 '① **0x401000 = 0x78 B 三子缓冲对象构造器**（ctor），子缓冲在 +0x00 / +0x28 / +0x50，每块 **0x28 B**；'
 '三块各自先经 0x407100 初置（edx=0x4000 / 0x64 / 0x2000，0x401005 / 0x401012 / 0x401021），'
 '再由 0x4071a0 覆盖速率三元组（edx, 1000, 0）：+0x00 块 cap=0x4000 rate=0x10624d、+0x28 块 cap=0x64 rate=0x28f、'
 '+0x50 块 cap=0x2000 但 rate 参数取 0x4000 ⇒ rate=0x10624d（**实测不对称，照实记录**）；'
 '尾部 0x401066..0x401070 再对 +0x00 调 0x407150 (cap=0x4000)。'
 '② 子缓冲字段实测：+0x00 标志（bit0=已初置，0x407116 `or ecx,1` / 0x407150 `or al,1`；bit1=待冲刷，由 0x4071e1 `or al,2` 置、由 0x401170 `and 0xfffffffd` 清）、'
 '+0x04 读指针 / 已消费计数、+0x08 cap<<16（0x407125 / 0x407159 / 0x407195）、+0x0c rate=(cap_arg<<16)/ms（0x4071a0 内 `shl 0x10` / `div`）、'
 '+0x10 ms=1000（0x407119 / 0x4071ae）、+0x14 辅助参数（0x407132 清 0，0x4071b9 取第二栈参）、+0x18/+0x1c 时基低/高（0x407113 / 0x407128 / 0x40718c）。'
 '③ **8 个新实例**：0x87e2c0 / 0x87e4e0 / 0x87e578 / 0x87e450 / 0x87e340 / 0x87e6a0 / 0x87e5f8 / 0x87e3c0，全部由 0x406b10 构造，'
 '每处形如 `mov ecx,imm32`（0x406b1f / b29 / b3d / b51 / b65 / b79 / b8d / ba1）→ 中间夹一条 `c7 05 槽=上一实例` → `call 0x401000`'
 '（0x406b24 / b38 / b4c / b60 / b74 / b88 / b9c / bb0），**严格 `b9…e8` 相邻口径只有 1 处**，其余 7 处跨度恰 10 B。'
 '0x406b10 唯一静态 e8 调用点 **0x52bbc7**（函数 0x52bb95，mix 初始化链 0x52bbb7→0x60d430 / 0x52bbbc→0x72aa40 / 0x52bbc1 `mov ecx,ds:0x840a70`）；'
 '析构侧 0x406d40 两站点 0x6be0c6 / 0x6bec33。'
 '④ **9 槽索引表 0x87e73c..0x87e758**：8 条 `c7 05 slot,obj` 立即数写（0x406b2e→73c=0x87e2c0、0x406b42→744=0x87e4e0、0x406b56→740=0x87e578、'
 '0x406b6a→748=0x87e450、0x406b7e→74c=0x87e340、0x406ba6→750=0x87e5f8、0x406b92→754=0x87e6a0、0x406bb7→758=0x87e3c0）'
 '**加 1 条 a3 动态写 0x406c4c `mov ds:0x87e73c,eax`**，eax = `[[0x87e728]+0x68]`（0x406c3a `mov eax,ds:0x87e728` + 0x406c40 `add eax,0x68`）'
 '⇒ **0x87e73c 有 2 个写点，其余 7 槽各 1 个，合计 9 个**（推翻「8 槽各 1 写点」）。'
 '⑤ **槽序非地址序**：slot→obj 为 0:0x87e2c0 1:0x87e578 2:0x87e4e0 3:0x87e450 4:0x87e340 5:0x87e5f8 6:0x87e6a0 7:0x87e3c0，'
 '恒等 0/8；但它与 ctor 调用顺序严格对齐（第 k 个被构造者写进第 k 个被写槽），相对地址升序只差两对交换（740↔744、750↔754）。'
 '⑥ 写/读点计数（函数入口按「上一条 ret 之后跳过 90/cc 填充」定界，26 个消费函数、83 个读点）：'
 'idx0 2W/4R、idx1 1W/9R、idx2 1W/8R、idx3 1W/8R、idx4 1W/4R、idx5 1W/15R、idx6 1W/5R、idx7 1W/30R；'
 '8 槽全表循环函数 3 个：0x406b10（构造）、0x4095b0（运行期，含 8×0x401080 复位 + 8×0x401170 清 bit1）、0x40a9a0（析构，同样 8+8）。'
 '⑦ **成对律实测**：读恰好 2 槽的函数对集合 {(3,7):1,(5,7):6,(2,6):1,(1,5):2}；gap=4 命中 4、gap=2 命中 6 ⇒ '
 '「slot i 与 slot i+4 成对」只在 4 个函数成立，另有 6 个函数是 (5,7)，**不能推广为全表成对律**。'
 '⑧ **三个命名流**（`call 0x408080(name)` 后接 `0x407b40(slotA)` / `0x407b50(slotB)`）：'
 'Music Stream(.data 0x844750) → slotA=idx2 / slotB=idx6；EVA Stream(0x84667c) → idx1 / idx5；Taunt Stream(0x846688) → idx1 / idx5；'
 '两个 helper 的落地字段实测：0x407b40 = `mov eax,[ecx+0x14]` + `mov [eax+0x94],edx`，0x407b50 同形落 **+0x9c**（完整 .text 写 +0x94 161 处 / +0x9c 145 处，非专属）。'
 '⑨ **R265 两处订正**：(a) 「0x4071b0 读 [+8]>>16」错——0x4071b0 不是函数入口（落在 0x4071a0 体内 +0x14），'
 '该 getter 真入口是 **0x4072b0**（`mov eax,[ecx+8]; shr eax,0x10; ret`，全 .text 唯一调用点 0x683ebc）；'
 '(b) 「三缓冲环形日志对象」应改称「三子缓冲计时统计对象」——子缓冲无环形回绕证据（0x4071c0 只做边界钳位与 bit1 置位），用途日志化未证。'
 '⑩ **字节级 vs 文本交叉核对**：c7 05 与 a3 的站点集合与 objdump 文本**对称差 0**；7 个 ctor 的 mov/call 之间夹 10 B 槽写是 R262 失步普查之外的独立形态，'
 '已由原始字节双实现确认（严格口径 1 处、40 B 窗口口径 9 处，与文本 9 处逐地址相等）。'
)
LIM_ADD=(
 '；**【R266 边界】**（a）0x87e2c0 全镜像仅 2 处引用（0x406b1f 构造 + 0x406b2e 写入 slot0），其余 8 个实例各仅 2 处，'
 '故「实例被谁消费」只能经槽间接判定，实例自身无独立消费者；（b）0x406c4c 的动态覆盖使 idx0 内容静态不可唯一确定'
 '（取决于 0x406c43 之前是否跳 0x406cf6），任何「slot0 恒等于 0x87e2c0」的断言不成立；'
 '（c）「子缓冲 = 0x28 B、对象 = 0x78 B」由 0x407150/0x4071a0 写入位移与 +0x50+0x28 推得，**不是**从分配长度得出'
 '（0x401000 不分配，调用方 MixFileClass 以 0x1e8 B 整块分配、ring 内嵌于 mix+0x68，0x402d3f `lea ecx,[ebx+0x68]` + 0x402d42 `call 0x401000`）；'
 '（d）9 槽 dst 整体 +0x1000 的负控**得 3（非 0）**：+0x1000 处 0x87f73c..0x87f758 是另一张真实全局表（0x40c7bd 装 0x7e18bc 等），'
 '所有 +0x1000 / +0x2000 之外的重叠负控读数已按实测登记，不当作「无命中」；（e）三流与槽的绑定只由「同函数内 name 调用后的两 helper」判据给出，'
 '未做运行期回读，且 EVA / Taunt 两侧槽对相同（1,5），静态无法区分两者是否共用同两缓冲；'
 '（f）本轮全部数字由主会话 _r266/m1..m11 自写脚本与原始字节双实现复算，审计 #885（deepseek / role=audit / 23 轮 / 11.83 分）'
 '三项复算其中项 2 与主会话预期不一致（0x87e73c 第二写点 0x406c4c），主会话已复算采纳并改写结论。'
)
EVID_ADD=('_r266/EVIDENCE_raw.txt; _r266/m1_census.py; _r266/m2_authoritative.py; _r266/m3_streams.py; _r266/m4_reach.py; '
 '_r266/m5_layout.py; _r266/m6_pairfield.py; _r266/m7_final.py; _r266/m8_pairsem.py; _r266/m9_ringinit.py; '
 '_r266/m10_canon.py; _r266/m10_canon.txt; _r266/m11_fields.py; _r266/m11_fields.txt; _r266/AUDIT_REPORT.md; '
 '_r266/work_A/census_A.txt; _r266/work_A/REPORT.md; _r266/work_B/bytescan.txt; _r266/work_B/REPORT.md; '
 'lead/next_re_20261117_r14/_cards/_r266/A_ringtable.md; lead/next_re_20261117_r14/_cards/_r266/B_bytescan.md')
new=list(f)
new[1]=f[1]+' '+STMT_ADD
new[4]=f[4]+LIM_ADD
new[3]=f[3]+'; '+EVID_ADD
data[i58]=new
os.makedirs(DSTDIR, exist_ok=True)
buf=io.StringIO()
w=csv.writer(buf, delimiter='\t', lineterminator='\n', quoting=csv.QUOTE_MINIMAL)
w.writerow(hdr)
for r in data: w.writerow(r)
out=buf.getvalue()
assert '\r' not in out
open(DST,'w',encoding='utf-8',newline='').write(out)
b=open(DST,'rb').read()
print('V632 written bytes=%d lf=%d cr=%d rows=%d sha=%s'%(len(b),b.count(b'\n'),b.count(b'\r'),len(data)+1,hashlib.sha256(b).hexdigest()))
print('F58 stmt=%d lim=%d evid=%d items=%d'%(len(new[1].encode()),len(new[4].encode()),len(new[3].encode()),len(new[3].split('; '))))
