import csv, io, hashlib, os, sys

TIER = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
src = TIER + '/R17_R131_FACTINDEX_V646/FACT_INDEX.tsv'
raw = open(src, 'rb').read()
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

ck('F0 V646 sha', hashlib.sha256(raw).hexdigest() ==
   '6de764421ea974a2f7074cb7d75ec245e3bb784df002c07008e5300289310238',
   hashlib.sha256(raw).hexdigest()[:16])
ck('F0b CR=0', raw.count(b'\r') == 0, raw.count(b'\r'))
ck('F0c bytes 531303', len(raw) == 531303, len(raw))
rows = list(csv.reader(io.StringIO(raw.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F0d 63 行 5 列', len(rows) == 63 and all(len(r) == 5 for r in rows),
   (len(rows), {len(r) for r in rows}))

ADD = (
 "【R290 追加·HouseClass 名册静态容器与本地玩家 House 的选择链】"
 "(1) **容器 0xa80228 身份直证**：全局 ctor 0x4e6ce0 在 0x4e6cfd 写 `c7 05 28 02 a8 00 e4 9e 7e 00` ⇒ vptr 0x7e9ee4，RTTI 解析（vt−4→COL 0x801448，COL+0xc→TD 0x8233a8，TD+8→名）得 `. ?AV?$DynamicVectorClass@PAVHouseClass@@@@`；同一 ctor 内 0x4e6ce7 `a3 2c 02 a8 00` 清 Items、0x4e6d11 `a3 38 02 a8 00` 清 Count、0x4e6d07 `c7 05 3c 02 a8 00 0a 00 00 00` 置 Growth=0xa、0x4e6cf1 `c6 05 34 02 a8 00 01` 与 0x4e6cf8 置 +0xc/+0xd 两个标志字节。dtor 0x4e6d20 在 0x4e6d28 `c7 05 28 02 a8 00 04 9f 7e 00` 把 vptr 切成 0x7e9f04 = `. ?AV?$VectorClass@PAVHouseClass@@@@`（基类视图，**不是第二个容器**）。字段布局（this=0xa80228）：+0 vptr、+4 Items(0xa8022c)、+8 Capacity(0xa80230)、+0xc/+0xd 标志(0xa80234/0xa80235)、+0x10 Count(0xa80238)、+0x14 Growth(0xa8023c)。"
 "(2) **按名查索引成员 0x50c170**：0x50c173 `a1 38 02 a8 00` 读 Count，0x50c184 `7e 72` Count<=0 直接未命中；0x50c186 `8b 2d 2c 02 a8 00` 取 Items，0x50c18c `8b 7d 00` 取首元素，0x50c192 `81 c7 f4 5f 01 00` 加 0x15ff4 取名字，0x50c19a `f2 ae` repne scasb 求长，0x50c1c2 `3a 1e` / 0x50c1cf `3a 5e 01` 逐字节比较，0x50c1f1 `83 c5 04` 步长 4，0x50c1f4 `3b d0` 与 Count 比较。两条 ret：0x50c1fb `83 c8 ff` 返 −1（ret@0x50c202）、0x50c206 `8b c2` 返 Edx 命中下标（ret@0x50c20c）。入参经 ecx 入栈于 0x50c180，0x50c1ba 载入 esi 后按**字节串**比较，函数体内无任何 [ecx+off] 对象字段读取 ⇒ ecx 是待查名字符串指针，不是 this。"
 "(3) **8 个直接调用点与 −1 处理**：0x41b17d / 0x44f8a8 / 0x4752ad / 0x51fb6d / 0x6877e9 / 0x68789b / 0x68acd4 / 0x74330f；其中 7 处紧跟 `cmp x,-1`；唯一不判空的 0x4752ad 把返回值当**移位位数**（0x4752b7 `8b c8`、0x4752b9 `d3 e2` shl edx,cl），不做数组下标 ⇒ 全语料**不存在**以 −1 作索引读 [0xa8022c]−4 的站点。"
 "(4) **HouseClass 名字字段 +0x15ff4 共 21 字节**：ctor 0x4f54a0 于 0x4f5d41 `88 9d f4 5f 01 00` 清首字节；名字之后的下一字节字段是 +0x16009（0x4f5d4d `88 9d 09 60 01 00`），0x16009−0x15ff4=0x15。两处落名均为 5 dword + 1 字节 NUL：0x4f62e9 `b9 05 00 00 00` + 0x4f62f8 `f3 a5`；0x68802d 同形 + 0x68803a `a4`。与 INI 读长度 0x14（20 字符）互洽。"
 "(5) **本地玩家 HouseClass* 的选择链（0x68acb3..0x68ad25）**：0x68acaa `a1 38 b2 a8 00` + 0x68acaf `85 c0` + 0x68acb1 `75 4c` 门控「仅 [0xa8b238]==0 走本路径」；0x68acb3 `8d 4c 24 24` lea 目标缓冲、0x68acb7 `6a 14` 长度 20、0x68acb9 push 缓冲、0x68acba push 0x889f64（空串默认值）、0x68acbf push 0x82bfa4 实测为 `Player`、0x68acc4 push 0x82bf9c 实测为 `Basic`、0x68acc9 `8b cf` this=edi、0x68accb `call 0x528a10`（通用 INI 读，全语料 650 调用点，5 实参 + ecx=this，对第 4 参判空、第 5 参 `cmp [esp+0x2c],2 / jl` 下限门禁）；随后 0x68acd4 `call 0x50c170` 求下标、0x68acd9 `83 f8 ff` 与 0x68acdc `75 02` / 0x68acde `33 c0` 把未命中改 0、0x68ace6 `8b 04 82` 取 `[edx+eax*4]`、0x68ace9 `a3 4c 3d a8 00` 写 [0xa83d4c]、0x68acee..0x68acf7 取 `[eax+0x34]` 再取 `[+0xb8]` 写 `[esi+0x1c74]`。⇒ **本地玩家 House = 按 INI `[Basic] Player` 名字在名册中查得者；未命中回落下标 0。**"
 "(6) **建屋两条路径与模式 4 方向订正**：0x687f10 循环按 [0xa8da78] 逐项 0x687f9b `68 b8 60 01 00` push 0x160b8（= HouseClass 对象尺寸）+ 0x687fa8 `call 0x7c8e17` 分配、0x687fc3 `call 0x4f54a0` 构造；0x687fce `83 3d 38 b2 a8 00 04` 与 0x687fd5 `75 73` ⇒ **jne 落点 0x68804a 才是模式 4**，该分支 0x68804a `ba 8c dc 83 00` 取字面量 0x83dc8c 实测为 `<human player>`，0x688059 `6a 14` / 0x68805f push 目标 / 0x688065 `call 0x7c91d0` 落名；非模式 4 才走 0x687fd7 段：0x7b66d0（UTF-16 串构造）→ 0x7b7f90（宽度转换）→ 0x7b6760（释放中间串）→ 0x7b5400（取指针，空则回 0x889f64 空串）→ 0x688012 `call 0x7c91d0`。两条分支同落 `[ebp+0x15ff4]`（0x68801f 与 0x688072 均 `8d 85 f4 5f 01 00`）。**R289 前的叙述写成「模式 4 用 INI 名」，方向相反，此处订正。** 0x689e90 读 `Header`/`StartX`/`StartY`（0x83de68/0x83de70/0x83de60）并于 0x68acff 回调 0x687f10；0x687f10 的调用点只有 0x68745e 与 0x68acff。"
 "(7) **0xa83d4c 生命周期**：`mov dword ptr [0xa83d4c],` 全语料 4 处且无其它写入形态 —— 0x52d9de `89 1d 4c 3d a8 00`（ebx，前 0x52d9c4 `33 db`）、0x685231 同形（前 0x68522f `33 db`）为每局重置清零；0x688109 `89 2d 4c 3d a8 00`（ebp = 0x4f54a0 返回值，受 0x688107 `75 0d` 门控，条件 [esp+0x10]==0，该槽在 0x687f66 置 −1、0x687f88 被选中索引覆盖、0x687fa0 `8b 1c 86` 取元素）与 0x68ace9 为赋值。三个标志位：0x68810f `+0x1ed=1`、0x68ad0c `+0x1ec=1`、0x68ad18 `+0x1ed=1`。"
 "(8) **0x50b6f0 三返回谓词与 +0x1ec/+0x1ed/+0x1ee 跨类复用**：0x50b6f0 `a1 38 b2 a8 00` + `85 c0` + `75 1d`；[0xa8b238]==0 分支读 byte[ecx+0x1ec]（0x50b6f9）与 byte[ecx+0x1ed]（0x50b703），皆 0 返 0（0x50b70d `33 c0 c3`）否则返 1（0x50b710 `b8 01 00 00 00 c3`）；非 0 分支 0x50b716 `8b 15 4c 3d a8 00` + 0x50b71e `3b ca 0f 94 c0` 与 [0xa83d4c] 同一性比较。217 个直接调用点、**0 处立即数引用**（不进 vtable）。对象写站点（排除 [esp+..] 栈局部）：+0x1ec 13 处、+0x1ed 5 处、+0x1ee 8 处；+0x1ed 与 +0x1ee 全为 byte 宽度，+0x1ec 为 4 byte + 9 dword；按所属函数首条 RTTI 立即数写归属，+0x1ec 跨 5 个名字（DynamicVectorClass@PAVTagClass / ObjectTypeClass / XSurface / TypeList@PBVVoxelAnimTypeClass / 不可归属）⇒ 该偏移是**多类复用**，不能按 HouseClass 单类定名。一致性检查：同法扫 +0x1f0 得 14 处 ≠ 13 处，说明扫描按偏移精确匹配。"
 "(9) **复算与交叉工具链**：`_r290/m02_final.py` 35 项、`_r290/m03_offsets.py` 17 项、`_r290/m04_namechain.py` 21 项，合计 73 项 PASS / FAIL 0；三脚本只读 `_r281_lead/insn.tsv` 与 `_r287b/lib.py`，未重扫 .text、未开 detail。`i686-w64-mingw32-objdump` 对 0x68acb3..0x68ad70 共 33 条与 Capstone 逐条一致（含 0x68acd4 `call 0x50c170`、0x68ace9 `mov %eax,0xa83d4c`）。子代理 #1068（hy4flash-free/exec，0x50c170 语义 / 8 调用点 / BSS / 步长 4 全 CONFIRMED，并把我方「ecx 是 this」订正为字符串指针）、#1069（同模型/exec，0xa8022c 2 写站点、两 RTTI、字段布局、4 写站点、两清零点每局初始化、反控 2/2 全 CONFIRMED，指出 0x4e6d20 为基类析构已采纳）。"
)
LIM = (" R290 追加：①HouseClass +0x1ec / +0x1ed 的业务名仍未取得（现仅知置 1/清 0 的站点），"
       "故本条只写「两字节被 0x50b6f0 当布尔消费」，不写业务语义；"
       "②0x4752ad 用 −1 当移位位数是否有意（−1&31=31 得 bit31）未取得，本条只写「不作数组下标」；"
       "③+0x1ee 的六处写者（0x4f7870 / 0x6dd8b0 / 0x6e1cc0 / 0x6e9050 / 0x6edca0 / 0x7393c0）类归属未取得；"
       "④0x528a10 是通用 INI 读（650 调用点）的判断依据是实参形状与体内判空/长度门禁，未逐站点核对语义；"
       "⑤「模式 4 = 战役/单机」是把 [0xa8b238] 的立即数 {0,3,4,5} 与字面量 `<human player>` 相连的解释，"
       "属**推断**而非字节事实，字节事实只有「模式 4 走 0x68804a 分支并使用该字面量」。")

out = []
for r in rows:
    if r[0] == 'F60':
        r = r[:]
        r[1] = r[1] + ADD
        r[3] = r[3] + ';_r290/EVIDENCE_R290.md;_r290/m02_final.py;_r290/m02_final.txt;' \
                    '_r290/m03_offsets.py;_r290/m03_offsets.txt;_r290/m04_namechain.py;' \
                    '_r290/m04_namechain.txt;_r290a/A_REPORT.md;_r290a/a_probe.py;_r290a/a_probe.txt;' \
                    '_r290b/B_REPORT.md;_r290b/b_probe.py;_r290b/b_probe.txt'
        r[4] = r[4] + LIM
    out.append(r)

buf = io.StringIO()
w = csv.writer(buf, delimiter='\t', quoting=csv.QUOTE_MINIMAL, lineterminator='\n')
for r in out:
    w.writerow(r)
newb = buf.getvalue().encode('utf-8')
ck('F1 CR=0', newb.count(b'\r') == 0, newb.count(b'\r'))
ck('F2 字节数增加', len(newb) > len(raw), (len(raw), len(newb)))
d = TIER + '/R17_R131_FACTINDEX_V647'
os.makedirs(d, exist_ok=True)
tgt = d + '/FACT_INDEX.tsv'
ck('F3 目标不存在（独占）', not os.path.exists(tgt))
with open(tgt, 'xb') as f:
    f.write(newb)
chk = open(tgt, 'rb').read()
rows2 = list(csv.reader(io.StringIO(chk.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F4 回读 63 行 5 列', len(rows2) == 63 and all(len(r) == 5 for r in rows2),
   (len(rows2), {len(r) for r in rows2}))
ck('F5 除 F60 外逐单元格不变', all(rows[i] == rows2[i] for i in range(63) if rows[i][0] != 'F60'))
i0 = [r[0] for r in rows].index('F60')
i1 = [r[0] for r in rows2].index('F60')
ck('F6a F60 grade 不变', rows2[i1][2] == rows[i0][2], rows2[i1][2])
ck('F6b F60 evidence 只增不减', rows2[i1][3].startswith(rows[i0][3]) and len(rows2[i1][3]) > len(rows[i0][3]))
ck('F6c F60 statement 只增不减', rows2[i1][1].startswith(rows[i0][1]) and len(rows2[i1][1]) > len(rows[i0][1]))
ck('F6d F60 limitations 只增不减', rows2[i1][4].startswith(rows[i0][4]) and len(rows2[i1][4]) > len(rows[i0][4]))
print('[OK] V647 %d bytes sha %s  F60 stmt %d lim %d evid %d'
      % (len(chk), hashlib.sha256(chk).hexdigest(), len(rows2[i1][1].encode()),
         len(rows2[i1][4].encode()), len(rows2[i1][3].encode())))
if fails:
    print('FAILS', fails)
    sys.exit(1)
