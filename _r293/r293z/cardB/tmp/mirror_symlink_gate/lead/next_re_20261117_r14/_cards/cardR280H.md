# R280-H · 跨家族只读审计（deepseek）

只读审计，不写任何文件，不改任何仓库内容。最多 50 轮，一次到位，禁止逐条命令磨预算。

## 待审结论（主会话 R280 实测，逐条判定 CONFIRMED / REFUTED / UNSUPPORTED）

镜像 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe。
可直接用 python3 + pefile + capstone，或直接读文本表 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（四列制表符：address_hex / bytes_hex / mnemonic / op_str，1392706 行）。
主会话复算脚本 /home/t628/projects/ra2-campaign-forge/_r280/m01_verify.py 可读但**不要运行**（会重复长扫描），只读源码理解口径即可。

### P1 · 12 个 MIX 落点全局的读者分布
GENERMD 0x884e18 / GENERIC 0x884e14 / ISOGENMD 0x884e28 / ISOGEN 0x884e24 四个全局：除 0x530460 装载器写入、0x6be5c0 关机块释放外，全镜像**无任何其它读者**。
MAPSMD 0x884e60 / MAPS 0x884e64 / MULTIMD 0x884dd8 / MOVMD 0x884e2c 四个：额外被 0x4791f0 释放并重建。
CONQMD 0x884e38 / CONQUER 0x884e3c / CAMEOMD 0x884e40 / CAMEO 0x884e44 四个：额外被 0x531680 读取做非空守卫。

### P2 · 0x531680 = CD-MIX 非空守卫
0x531680 依次 mov ecx,[0x884e38] / [0x884e3c] / [0x884e40] / [0x884e44]，每个后跟 cmp ecx,ebx; je 0x5318a7；非零则 push ebx; call 0x5b43f0（该函数字节 b0 01 c2 04 00 = 恒返 1, ret 4）；四段全过才继续初始化。任一段为 0 → 0x5318a7（32 c0 5b 81 c4 d8 00 00 00 c3 = 返 0）。
调用者唯一：0x52c946，位于函数 0x52c8?? 内，紧接 0x52c939 push 0x825d44 "Init Bulk Data"；失败后打印 0x825d18 "Failed to initialize Rules!"。

### P3 · 0x4791f0 = .?AVCD@@ 虚表 0x7e4c30 的 slot2
0x7e4c30-4 = 0x7fcc60（COL），u32(0x7fcc60+0xc) 指向的 TD 名 = ".?AVCD@@"。slot0=0x4790e0、slot1=0x479110、slot2=0x4791f0，表长 3。
0x4791f0 先按序释放 7 个全局（0x884e2c MOVMD / 0x87e738 THEME / 0x884ddc MULTI / 0x884dd8 MULTIMD / 0x884e64 MAPS / 0x884e60 MAPSMD / 0x884e34 MAIN），每个都是 GLOBAL 非空则 call [vptr]（push 1）再写 0；随后重建 MAIN.MIX(0x81c314)、MAPSMD%02d.MIX(0x81c2ec)、MAPS%02d.MIX(0x81c2c4)、MULTIMD.MIX(0x81c284)、MULTI.MIX(0x81c258)、THEME(MD).MIX(0x81c24c/0x81c220)、MOVMD%02d.MIX(0x81c210)。
其中 MAPS 与 MOVMD 建失败走 0x81c2b4 "FAILED!" 并返 false（0x47946e / 0x479664）。

### P4 · 关机释放块 0x6be5c0..0x6be8d0 释放 24 个全局
逐个为 mov ecx,[GLOBAL]; cmp ecx,ebx; je skip; mov reg,[ecx]; push 1; call [reg]; mov [GLOBAL],0。含 0x884e30 与 0x884e6c 两个**只在此处出现**的全局（全镜像各 2 条引用，无写者）。

### P5 · ATC slot7 = 0x4103e0
字节 56 8b 74 24 0c 85 f6 75 09 b8 03 40 00 80 5e c2 08 00 / 8b 4c 24 08 8b 01 ff 50 30 83 c0 04 89 06 c7 46 04 00 00 00 00 33 c0 5e c2 08 00。
即 arg2 空返回 0x80004003；否则 ecx=arg1（对象），call [eax+0x30]（= 该类虚表 slot12），返回值 +4 写入 arg2[0]，arg2[4]=0，返 0，ret 8。
slot12 在 13 个同构类中：AbstractTypeClass 为 0x4c9150 桩，其余 12 个互异（0x41ffe0/0x46d070/0x512720/0x691f80/0x6a4910/0x6e64a0/0x6e87e0/0x6f20b0/0x7236e0/0x727cb0/0x75e4f0/0x7730d0），R279 已定 slot12 = GetObjectSize。

### P6 · ATC slot13 = 0x410be0 / AC slot13 = 0x410410
0x410410 体内只有两次调用：0x4a1d50（写 4 字节，源 [esi+0x10]）与 0x4a1ca0（bit 打包，源 byte[esi+0x20]），ret 4。
0x410be0 先 call 0x410410，再三次 call 0x4a1db0（写字符串，源 lea [esi+0x24] / lea [esi+0x64] / lea [esi+0x3d]），ret 4。
结论：slot13 是把对象字段写进**流**的序列化槽（区别于 slot26 0x410b90 写 INI 的 Name/UIName）。

### P7 · ATC slot19 / slot22 / slot24
slot19 = 0x4104f0：sub esp,0xc 造 12 字节临时；lea edx,[esp]；push edx；call [eax+0x48]（= slot18），返回指针后三次 mov 把 [ecx]/[ecx+4]/[ecx+8] 拷到 arg1[0..8]，ret 8。
slot22 = 0x410540：同构体但 ret 4。
slot24 = 0x410c20：只有 c2 04 00。
三者 13 个同构类**全部不覆写**（13/13 同值）。

## 审计要求（一次命令输出全部判定）
1. 逐条 P1..P7 给 CONFIRMED / REFUTED / UNSUPPORTED，REFUTED 必须给出与之矛盾的地址与字节。
2. 特别核验三处最容易出错的口径：
   a. P1 的"无任何其它读者"必须用 insn.tsv 全表检索确认，注意 capstone 对 <=9 位移输出十进制、对 >=0x0a 输出十六进制，地址字面量一律 0x 前缀；
   b. P5 的 arg1/arg2 归属必须自己按 push/sub esp 后的 esp 偏移复算，不要信任主会话的 [esp+8]/[esp+0xc] 读数；
   c. P6 的 0x4a1d50 / 0x4a1ca0 / 0x4a1db0 三者语义必须各自独立确认（不要因为主会话说"写流"就默认）。
3. 给出你认为**最站不住的一条**并说明理由。
4. 不要提出新的取证任务，不要修改任何文件。

## 交付
≤35 行：P1..P7 七行判定 + 三处口径核验结论 + 最弱一条 + 一句总体意见。
