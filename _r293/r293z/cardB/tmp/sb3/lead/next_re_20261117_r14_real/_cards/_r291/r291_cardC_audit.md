# R291 卡 C（跨家族只读审计 · work/cn:deepseek-v4.1-flash）· 复算本轮四条主结论

## 角色与边界
只读。只允许读文件与跑脚本统计，禁止修改仓库任何文件，禁止派发子代理，禁止追查 harness / server.py / re_guardian.py / re-tool 源码，禁止追查历史轮次取消原因。轮次上限 50，一条命令取全证据，禁止逐条试探。产物只写 /home/t628/projects/ra2-campaign-forge/_r291c/AUDIT_REPORT.md。

## 可用输入
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令索引 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（列：十六进制地址 TAB 字节 TAB 助记符 TAB 操作数）
- PE 辅助 /home/t628/projects/ra2-campaign-forge/_r287b/lib.py（rd / dis / r2o / sec_of）
- 主会话脚本与输出 /home/t628/projects/ra2-campaign-forge/_r291/m14_verify.py 与同目录 m01_recon.py m03_pred.py m12_ini.py
- 执行卡 A 产物 /home/t628/projects/ra2-campaign-forge/_r291a/（可能尚未生成，缺则跳过并注明）
- 执行卡 B 产物 /home/t628/projects/ra2-campaign-forge/_r291b/（可能尚未生成，缺则跳过并注明）

## 防 OOM 硬红线
禁止整段 .text 开 detail 一次性 disasm。读 insn.tsv 检索，命中地址才用 lib.dis(addr, size<=256)。脚本带 timeout 300。

## 待审命题（逐条给出你自己算出的值）
P1. HouseClass +0x1ED 的来源是 INI 键 PlayerControl：0x500bbe push 0x824e28（该地址字符串等于 PlayerControl）→ 0x500bd6 call 0x5295f0 → 0x500bdd mov byte ptr [ebx + 0x1ed], al。请复算三处字节、字符串内容、以及 +0x1ED 其余写站点清单，判定该命题成立与否。
P2. 0x687f10 第一循环（元素 0xa8da78 / 计数 0xa8da84）建的每个 HouseClass 在 0x6880ad 置 +0x1EC=1；第二循环（元素 0xa8b29c / 计数 0xa8b274 / 上界 0xa8b2bc 即 8 槽）建的每个 HouseClass 在 0x6881b1 置 +0x1EC=0。请复算两循环边界与两条写指令字节，并判定「+0x1EC 区分场景房与槽位房」这一解释是否被静态证据支持。
P3. 0x50b6f0（历史命名 HouseClass::IsPlayerControl）双分支：模式全局 [0xa8b238] 为 0 时返回 (byte[ecx+0x1EC] || byte[ecx+0x1ED])；非 0 时返回 (ecx == [0xa83d4c])。请复算三条 ret 与全部字节，并单独评估：若 +0x1EC 对每个场景房都为 1，则模式 0 分支对玩家判定还有多少区分力；给出你认为的口径风险。
P4. 0x4f56e5 / 0x4f56eb / 0x4f56f1 是 HouseClass ctor 0x4f54a0 用 bl（此时 ebx=0）清 +0x1EC / +0x1ED / +0x1EE 三字节。请复算三条字节与 ebx 为零的证据（找到 0x4f54b2 的 xor ebx,ebx 或等价），判定成立与否。

## 交付
写 /home/t628/projects/ra2-campaign-forge/_r291c/AUDIT_REPORT.md，逐项列出：主会话断言、你算出的值、你的判据、CONFIRMED / REFUTED / PARTIAL、口径风险。若与主会话不一致，直接写不一致，不要迎合。卡面与产物不使用反引号字符。
