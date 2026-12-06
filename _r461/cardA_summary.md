# S461-R461-A cardA summary

- EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- size_dec=4825360; sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; sha256_match=True
- ImageBase=0x00400000; .text VA=0x00401000 raw=0x1000 size=0x3e0000; .rdata VA=0x007e1000 raw=0x3e1000 size=0x31000

## 结论

- VERDICT=H2
- H2：两处实参来源不一致（push 序列/edi 链/ebx 来源/调用后字段写回共 4 项 FAIL），命中候选解释中“源不是同一 ebx / 实参来源不一致”；虽然两处都做了 sub [esi+4],edi 与 add [esi],edi 的游标推进，但 0x7D0A20 的调用方语义不唯一，不能归一为单一复制/追加模式。

## 可复算要点

- 0x7C9549: call_bytes=e8d2740000 rel32=0x000074d2 target=0x007d0a20 push=['pushedi', 'push[esi]', 'pushebx'] edi_chain=movedi,[ebp+0xc]|imuledi,[ebp+0x10]|testedi,edi|movedi,ecx|movedi,eax ebx_src=movebx,[ebp+8] post_writes=['sub[ebp+8],edi', 'sub[esi+4],edi', 'add[esi],edi']
- 0x7C9660: call_bytes=e8bb730000 rel32=0x000073bb target=0x007d0a20 push=['pushedi', 'push[ebp+8]', 'push[esi]'] edi_chain=movedi,[ebp+0xc]|imuledi,[ebp+0x10]|testedi,edi|movedi,ebx|movedi,eax ebx_src=movebx,edi post_writes=['sub[esi+4],edi', 'add[esi],edi']
- sub [esi+4],edi: A=[(8164689, '297e04', 'sub[esi+4],edi')]; B=[(8164965, '297e04', 'sub[esi+4],edi')]
- add [esi],edi: A=[(8164692, '013e', 'add[esi],edi')]; B=[(8164968, '013e', 'add[esi],edi')]

## 计数

- full-image: entry_anchor=2 shift1=2 e8A=1 e8B=1 wrongA=0 wrongB=0 deadbeef=0
- aligned .text: e8A=1 hits=['0x7c9549']; e8B=1 hits=['0x7c9660']; wrongA=0 wrongB=0 deadbeef=0

## 反对证据 / 仍缺证据

- CHECK_FAIL push_signatures_identical: A=['pushedi', 'push[esi]', 'pushebx'] B=['pushedi', 'push[ebp+8]', 'push[esi]']
- CHECK_FAIL edi_chain_identical: A=movedi,[ebp+0xc]|imuledi,[ebp+0x10]|testedi,edi|movedi,ecx|movedi,eax B=movedi,[ebp+0xc]|imuledi,[ebp+0x10]|testedi,edi|movedi,ebx|movedi,eax
- CHECK_FAIL ebx_source_identical: A=movebx,[ebp+8] B=movebx,edi
- CHECK_FAIL post_write_signature_identical: A=['sub[ebp+8],edi', 'sub[esi+4],edi', 'add[esi],edi'] B=['sub[esi+4],edi', 'add[esi],edi']
- 未做动态采样，不证明运行期对象身份；窗口外 ebx 来源不外推。
- 证据全文见 cardA_evidence.txt；脚本无子进程，ORPHAN_CHECK child_count=0；elapsed_sec=13.295
