# _r263 产物索引（R17 第 263 轮）

## 主直接产物
- EVIDENCE.md — 本轮证据档（问题/判别观察/逐条结论/复算/自抓错/未取得）
- GATE_AFTER.txt — 门禁复测记录

## 主会话脚本 m1–m21（全部自写，未复用子代理中间产物做结论）
- m1_recon.py — 段表 + CRT 启动表边界
- m2_this_mv.py — 窗口地址装入寄存器 / mov ecx,<窗口> 普查
- m3_callers_consts.py — .rdata double 常量实读 + e8/e9 调用者（首版）
- m4_layout.py — 候选函数入口的启动表归属
- m5_object_extent.py — vtable 槽数（连续 .text 指针）+ 对象跨度
- m6_rtti_verify.py — COL/TD 名称解析（GenericList / GenericNode / List<MixFileClass*> / BlowStraw）
- m7_ruleD.py — 逐槽绝对形普查（首版 R/W 判据有错，见 m17）
- m9_rawbytes.py — 原始字节直搜（不解码的第二口径）
- m10_verify_ruleD.py — ctor/dtor 原始字节解码 + 调用者 + COMDAT 折叠前缀
- m11_timer_region.py — 0xabef40..0xabefd8 扩展普查 + 启动表归属
- m12_bst_and_atexit.py — BST 插入字节窗口 + _onexit 注册 + 单槽表验证
- m13_exact_layout.py — ctor 写序列的偏移还原
- m14_trig_and_atexit.py — 三角函数表候选检验（首轮把 0x85d0a4 误当 sin 表去比，11/1024；改比 tan 后 1010/1024，再放宽到 signed/排除 2 个超精度点后 4094/4096）
- m15_mix_strings.py — 读者函数体内可打印立即数 / MIX 串普查
- m16_final_verify.py — 表槽数、常量、对象跨度、dtor 不可直接引用
- m17_rw_fix.py — R/W 判据修正（助记符表）
- m18_diffA.py / m19_diff_norm.py — 与执行卡 A 的逐槽比对（归一化后 diff = NONE）
- m20_slotcount.py — 连槽数 + BST 节点布局字节解码
- m21_density.py — .data 引用密度基线与二项尾概率

## 两张表的定性与判据演进（重要）
- `0x4cad50` 用的是索引表 **0x85d0a4**：字面量 `and 0x80000fff` 之后按 `&0xfff` 取 `.text` 外的 `flds 0x85d0a4(,eax,4)`。首轮把它当 sin 表比 → 11/1024（否定）；改比 tan(2πi/4096) → 1010/1024；再放宽容差至 3e-5 并排除 i=1024 / 3072（|tan|≈1.6e16 / 5.4e15 超 float 精度）→ **signed 4094/4096，sign-flipped 0**。表长 4096（终点 0x8610a4）。
- `0x4cade0` 用的是 **0x8610b4**：`fdivs 0x8650b8`（实读 0.024413354694843292 ≈ 25/1024）→ ftol → 取绝对值 → `cmp 0x1001` → `flds 0x8610b4(,eax,4)`，越界取 `0x7e897c`(=π/2) 并按符号 `fchs`。表 **atan(i×25/1024)** **4095/4095** 全匹配（容差 2e-5），表长 4097，终点 **0x8650b8**（与该除数常量同址）。
- 两表相隔 0x4010，中间 16 字节间隙（0x8610a4..0x8610b4）。

## 子代理产物
- A_cluster/（#871 hy4flash-free/exec）：census.json / census.txt / negatives.json / REPORT.md
- B_groups/（#873 hy4flash-free/exec，原件在 lead/next_re_20261117_r14/_cards/_r263/B_groups/，此处为副本）：funcs.json / sameobj.json / REPORT.md
