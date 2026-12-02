# R257 卡 A2：只读跨家族审计（deepseek），审计以下 6 条断言

工作目录 /home/t628/projects/ra2-campaign-forge
只读。禁止修改任何文件。禁止追查 harness/server.py/re_guardian.py/re-tool 源码。
可用产物：_r257_r17/m1_metrics.json、m1_hosts.json、m2_recall.json、m3_metrics.json、
          m3_evidence.json、a1_objdump.json、_r255_r17/m7.json、out/reverse/symbols.json

## 待审计断言（逐条给 CONFIRMED / PLAUSIBLE / REFUTED + 理由 + 复算命令）

A1. 全 .text 线性扫描后，「mov dword ptr [reg+disp], imm32 且 imm32 属于 m7.json 的 1214 个 V」的存点共 5388 条 = esp 1188 + 非 esp 4200。
    （两种反汇编器 capstone 与 objdump 给出相同的 1188/4200，二进制 _r257_r17/m1_metrics.json 与 a1_objdump.json 可对照）

A2. 「非 esp 存点位移集合 D(V) 不是该表自身 mdisp 集合 md(V) 的子集」的表共 98 张，且这 98 张全部 voff==0。

A3. 判据「存点 addr 向前回溯同基址寄存器最多 4096 字节，遇到该寄存器被改写即停，停前遇到 mov [同一寄存器+0], T_host 且 T_host 属于表集合且 != V 则命中」下，98 张中 41 张找到宿主。
    重点核实：窗口放宽到 16384 / 65536 命中数是否仍为 41（若是，说明不是窗口不够而是链真断）。

A4. 同一判据的负控：把存点地址换成 .text 内伪随机地址（种子 20261130 / 0x5257，寄存器不变），
    capstone 得到 4.9%（分母 143），objdump 得到 3.5714%（分母 280）。两者分母不同属预期（试探存点选取不同），
    但都必须显著低于 41/98 = 41.84%。

A5. 数据流版判据（m3_dataflow.py）里，我认定「cov_z 只有 3/954」这个结果**不足以**证明 voff==0 的表不是成员子对象，
    原因是构造器常从参数取 this（mov esi,[esp+4]），状态追踪覆盖不到。请判断这个自我否定是否成立，
    若你认为该结论其实可作数，请给出理由。

A6. 我在 m2_recall.py 第一版里对 disp!=0 的存点提前 return 导致同一判据给出 41 与 14 两个数，
    修正后为 41/41/41。请核实「非零位移存点不得断链」这条修正是否正确——即 mov dword ptr [reg+12], imm 是否改变了 reg 本身。

## 输出
一次性输出全部 6 条的判定与理由。不要修改文件。不要逐条磨预算。
