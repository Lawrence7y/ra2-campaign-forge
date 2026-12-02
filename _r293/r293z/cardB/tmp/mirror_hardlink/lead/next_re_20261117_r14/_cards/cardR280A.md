# R280-A · MIX 落点全局读者普查与装载优先级

## 角色与预算
执行卡。role=exec。预算 80 轮。模型 work/cn:hy4flash-free。禁止动态调试，全部静态。**必须一次命令输出全部证据，禁止逐点试**。严禁对整段 .text 开 detail=True 一次性 disasm；用文本表 + 小于等于 64KB 分块。

## 已知地面真值（主会话已实测，直接引用，不要重测）
- 镜像: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 工具库: 在脚本开头写 sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279') 再 from n_util import * ，提供 rd(va,n) / u32(va) / u8(va) / dis(va,n) / in_text(va)。
- 全量指令文本表: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv，格式为 制表符分隔四列: address_hex / bytes_hex / mnemonic / op_str，共 1392706 行。用它做交叉引用扫描，不要自己重新反汇编全镜像。
- 0x530460 是 MIX 批量装载器，调用 MixFileClass 构造器 0x5b3c20 共 22 个站点，把结果指针写入下列 12 个全局（写后紧跟一条 mov 同全局,0 兜底）:
  CONQMD 到 0x884e38, GENERMD 到 0x884e18, GENERIC 到 0x884e14, ISOGENMD 到 0x884e28, ISOGEN 到 0x884e24, CONQUER 到 0x884e3c, CAMEOMD 到 0x884e40, CAMEO 到 0x884e44, MAPSMD 到 0x884e60, MAPS 到 0x884e64, MULTIMD 到 0x884dd8, MOVMD 与 MOVIES 到 0x884e2c。
- 已确认 0x7d5408 返回堆拷贝字符串指针，0x5b3c20 构造出 0x28 字节 MixFileClass，vptr 0x7edf50。

## 待回答的问题
八个落点（0x884e18, 0x884e14, 0x884e28, 0x884e24, 0x884e60, 0x884e64, 0x884dd8, 0x884e2c）各自的**读者**是谁，读者是否对空指针做了回退（判 0 分支），以及读取时序是否早于 0x530460 的写入（即是否存在"装载前先读"的错序）。

## 步骤（全部可机械核验）
1. 对 8 个全局地址，在 insn.tsv 里统计出现次数，并把每一行按窗口分类:
   - 位于 0x530460 到 0x5312a0 内 = 写者（用 mov 形式确认）
   - 位于 0x530000 到 0x530180 内 = 扫描器段
   - 其余 = 候选读者
   输出每个全局的 总命中 / 窗内 / 窗外 三个数，以及窗外每一条的 address + 原文。
2. 对每个窗外的候选读者，判定读法：
   - 若是 cmp dword [va],0 或 mov reg,[va] 后紧跟 test reg,reg 且随后有 je/jne → 记"有零判分支"，给出跳转目标地址。
   - 若是 mov [va],reg 形式 → 记"额外写者"，给出所在函数入口（用 0xCC 填充或已知边界最近的前缀定位；若无法定界就如实写"未定界"）。
   - 其他形式 → 记"其他"。
3. 给出每个读者的所属函数。函数边界判据：用 0xCC 和 0x90 填充最长的前向空档，或已知调用目标。必须声明所用判据，不得预估。
4. 对 0x884dd8 与 0x884e60/0x884e64 单独统计：这两组在 R279 是分段对（MULTIMD 单写、MAPSMD 与 MAPS 成对），核对是否存在同一函数里先后读两者的代码，若有给出地址并抄字节。
5. 若某全局的窗外命中为 0，明确写"无静态读者"，并写清这是排除了哪种解释（例如该 MIX 只供游戏内运行期通过别名字段访问）。

## 输出
把所有中间结果写成 /home/t628/projects/ra2-campaign-forge/_r280/A_census.txt，脚本写成 _r280/A_readers.py。脚本必须自带正反控自测：
- 正控：0x884e3c（CONQUER）必须至少命中 0x530460 窗内 2 条（写入 + 兜底 mov 0）；
- 正控：insn.tsv 总行数等于 1392706；
- 反控：0x884e68 这个错误地址必须命中 0 条（证明 0x884e60 才是 MAPSMD 真落点，不是 0x884e68）。

## 交付格式（最终消息）
用 ≤40 行给出：八全局逐一的一行结论（地址 / 总命中 / 窗内 / 窗外 / 读者函数或"无静态读者" / 零判分支有无）+ 结论性判断"哪几个 MIX 的空指针会导致硬失败、哪几个只降级" + 每一条结论对应的地址与字节。不要复述任务描述。
