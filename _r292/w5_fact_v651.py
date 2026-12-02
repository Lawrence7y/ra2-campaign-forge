import os,hashlib
SRC='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V650'
DST='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V651'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=os.path.join(SRC,'FACT_INDEX.tsv'); d=open(src,'rb').read()
assert d.count(b'\r')==0
print("src %s %d"%(sha(src)[:16],len(d)))
os.makedirs(DST,exist_ok=True)
ADD=(" 【R292 组·审计订正】跨家族审计 #1078（deepseek-v4.1-flash 只读）13 条结论经 m11_audit_recalc.py 18 PASS/0 FAIL 复算全部采纳："
     "A4 补前置门控 —— 0x64c9f4 清零点除位于 EXIT（事件类型 0x13，6 站点 0x64c44e/0x64c644/0x64c7b6/0x64c87d/0x64c91b/0x64c9e2）分支外，另受 0x64c9c3 test byte ptr [0xa8d5f8],2 门控。"
     "A6 口径订正 —— +0x1EC 的 92/68 不对称：byte 92 = mov 类 83 + cmp 类 9；dword 68 = 间接 call 穿越 60 + mov 类 8，68 里 60 条是 call dword ptr [reg+0x1ec] 虚调用而非字段读，不可合并称读站点。"
     "B2 削弱 —— +0x28 的 10 字节 0xFF 填充成立，但同族 0x5e1360 有 12 字节写回（0x5e1366 [eax] / 0x5e136e [eax+4] / 0x5e1377 [eax+8] 各 dword），且「无 vtable ⇒ 非虚函数对象」是无效推理。"
     "B3 补全 —— +0x4b 全语料写站点 30 处（B 卡只列 3）；HouseType 有 0xa83c9c 指针表硬证。"
     "B5 补注 —— +0x73 另三处插入路径用立即数 -1（0x5bad67 / 0x5badff / 0x6ad69c）。"
     "B6 推翻（本轮最实质订正）—— 0x85 描述符字段至少延伸到 +0x84："
     "① 漏字段 +0x48/+0x49 byte：0x5c401e 8a 46 48 mov al,[esi+0x48]；0x5c3f96 8a 46 49、0x5c400a c6 46 49 00、0x5c4196 8a 46 49、0x5c4282 c6 42 49 01，五站点全落描述符体 0x5c3ec0 而 B 字段表无此行；"
     "② +0x7f 是判空后使用的 dword 指针：0x5dcf99 mov edx,[0xa8da78] → 0x5dcf9f mov eax,[edx+esi*4] → 0x5dcfa2 8b 50 7f mov edx,[eax+0x7f] → 0x5dcfa5 test edx,edx → 0x5dcfa7 jne，否则 push 0x831288（D:\\ra2mdpost\\netdlg2.cpp）与 0x831460（GUI:HostNoMap）后 call 0x734e60 走致命错误；"
     "③ 0x78a3f6 call dword ptr [eax+0x7c]、0x7a5457 call dword ptr [edx+0x84] 两处虚调用说明 +0x7c / +0x84 亦承指针。"
     "⇒ B 报告「0x7f..0x84 仅为分配尺寸余量」作废，133 字节对象字段区 +0x00..+0x84 已证。"
     "本轮另订正 R291/R292 早期口径：0xa8b238 全语料无负值写入，16 处 cmp [0xa8b238],ebp 的 ebp 实测为 0，「ebp 多为 -1」的默认假设推翻；"
     "0x52d9a0 真边界 0x52d9a0..0x52eb57（0x11b7 字节 / 1148 条），R291 的 0x52f3f0 是 call 目标口径产物。")
out=[]
hit=0
for l in d.decode('utf-8').split('\n'):
    if l.startswith('F60\t'):
        c=l.split('\t'); assert len(c)==5
        c[1]=c[1]+' '+ADD
        c[3]=c[3]+";_r292/m11_audit_recalc.py;_r292/C_AUDIT.md"
        c[4]=c[4]+(" R292 审计订正后新增边界：0x85 描述符 +0x48/+0x49 byte 字段与 +0x7f/+0x7c/+0x84 指针字段的业务名未定；"
              "描述符字段区已证到 +0x84，+0x85 之后无剩余字节。")
        l='\t'.join(c); hit+=1
    out.append(l)
assert hit==1
nd='\n'.join(out).encode('utf-8')
dst=os.path.join(DST,'FACT_INDEX.tsv'); open(dst,'wb').write(nd)
assert nd.count(b'\r')==0 and len(nd)>len(d)
print("dst %s %d"%(sha(dst),len(nd)))
open('/tmp/r292_v651.txt','w').write("%s %d"%(sha(dst),len(nd)))
