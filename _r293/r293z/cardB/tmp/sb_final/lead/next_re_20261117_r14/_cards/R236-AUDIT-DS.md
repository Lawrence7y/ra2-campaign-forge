# R236 跨家族只读审计（deepseek）：1214 COL / 260 未登记虚表槽 / 88 失配三条结论

## 角色
只读审计员。工作目录 /home/t628/projects/ra2-campaign-forge。python3 + capstone + pefile。
禁止修改任何既有文件；只读 + 只写 _r236_r17/audit_ds/ 下你自己的脚本与报告。
复用 _r232_r17/lib.py：bytes_at / dword / u16 / u8 / sec_of / off_of / insn_at / cstr / DATA / SECS / TEXT_VA0 / TEXT_VA1 / load_endmap。

## 你要独立复算的 6 条结论（每条给 PASS/FAIL + 你自己的数字）
A1 全镜像（.rdata 与 .data 全段、4 字节步进）按如下谓词扫出的 COL 恰好 1214 条：
   谓词：dword(p)==0 且 td=dword(p+0xc) 落在 .rdata/.data 且 bytes(td+8) 以 "?A" 开头
   且 chd=dword(p+0x10) 落在 .rdata/.data 且 dword(chd+8) 在 1..64 且 dword(chd+0x0c) 非 0。
A2 这 1214 条两条之间间隔都 >= 0x18（互不重叠）。
A3 满足 dword(vt-4)==某 COL 且 dword(vt) 是 .text 指针的 vt 恰好 1214 个，且 COL 与 vt 一一对应
   （没有一条 COL 对应两个 vt）。
A4 这 1214 个 COL 指向 954 个不同 TypeDescriptor。
A5 symbols.json 里 vtable_va 与 col_va 都非空的类恰好 954 个；其中 exactly 88 个满足
   dword(vtable_va-4) != col_va；并且这 88 个的 col_va 都是其 TD 下地址最低的那条 COL，
   而 dword(vtable_va-4) 中 82 个是地址最高的那条（6 个不是）。
A6 「未被 symbols.json 登记的 vt 槽」= 1214-954 = 260 个，其中 88 个是各自 TD 里地址最低的
   COL 对应的 vt（因为 symbols.json 取了最高那条）。

## 还要你独立核一条子项（不要展开调查，只报数）
A7 这 260 个未登记 vt 中，slot0 的字节若为 83 6c 24 04 xx（sub dword ptr [esp+4], imm8）
   或 81 6c 24 04 xx xx xx xx，则要求 imm 恰等于该 vt 自己 COL 的 mdisp（dword(COL+4)）。
   报出满足该形态的条数、以及 imm == mdisp 的条数。

## 反控要求（必须做，至少 3 条）
R1 把 A1 谓词里的 bytes(td+8) 改成 bytes(td) 再扫，COL 数应塌到接近 0。
R2 把 A3 的「dword(vt) 是 .text 指针」删掉，vt 数应显著变大（说明该谓词有区分力）。
R3 取一条已知 vtable（例如 0x7ee8e8）验证 dword(0x7ee8e8-4) 确实是一条 COL 且其 td 名字以 "?A" 开头。

## 纪律
- 一次取证：一条命令输出全部证据，禁止逐条单点命令磨预算。
- 防 OOM：禁止整段 detail=True 一次性 disasm；逐点 lib.insn_at。
- 允许并鼓励「结论不成立」，但必须给出你自己的数字与判据。
- 不许追查 harness / re_guardian / re-tool 源码、历史轮次取消原因等元数据。

## 交付
_r236_r17/audit_ds/audit.py + _r236_r17/audit_ds/audit.out（以 DONE 结尾）+ _r236_r17/audit_ds/VERDICT.md
（A1~A7 + R1~R3 逐条，含你自己的数字与 PASS/FAIL 表）。50 回合内完成。
