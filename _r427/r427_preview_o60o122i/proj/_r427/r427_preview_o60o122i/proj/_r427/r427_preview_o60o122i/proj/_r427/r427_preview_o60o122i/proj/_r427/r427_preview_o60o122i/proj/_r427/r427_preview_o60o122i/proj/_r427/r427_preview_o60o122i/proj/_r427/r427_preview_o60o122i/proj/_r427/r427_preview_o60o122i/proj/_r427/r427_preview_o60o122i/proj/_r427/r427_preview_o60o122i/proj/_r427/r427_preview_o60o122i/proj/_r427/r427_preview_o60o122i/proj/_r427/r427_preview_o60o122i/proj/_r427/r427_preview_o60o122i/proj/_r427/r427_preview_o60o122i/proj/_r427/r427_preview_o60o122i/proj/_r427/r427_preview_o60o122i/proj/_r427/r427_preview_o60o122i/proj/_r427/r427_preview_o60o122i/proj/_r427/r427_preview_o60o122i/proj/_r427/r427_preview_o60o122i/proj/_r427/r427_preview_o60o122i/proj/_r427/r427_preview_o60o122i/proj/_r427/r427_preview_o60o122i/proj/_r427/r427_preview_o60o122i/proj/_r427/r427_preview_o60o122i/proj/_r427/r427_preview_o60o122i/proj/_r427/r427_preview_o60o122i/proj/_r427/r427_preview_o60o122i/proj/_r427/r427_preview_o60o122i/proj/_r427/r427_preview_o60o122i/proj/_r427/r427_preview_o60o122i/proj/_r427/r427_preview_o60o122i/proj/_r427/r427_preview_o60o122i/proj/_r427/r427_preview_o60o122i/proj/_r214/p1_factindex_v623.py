# -*- coding: utf-8 -*-
"""R214 p1：FACT_INDEX V622 -> V623。只在 F61 statement 末尾追加 R214 locale 证据组（⑩），
其余 60 行与表头逐字节不变（D6「不许缩」允许追加）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
OLDV=TIER+'/R17_R131_FACTINDEX_V622/FACT_INDEX.tsv'
NEWDIR=TIER+'/R17_R131_FACTINDEX_V623'
raw=open(OLDV,'rb').read()
osha=hashlib.sha256(raw).hexdigest()
print('V622 sha %s bytes %d'%(osha,len(raw)))
assert osha=='5f4758d3f4538c75e118ff6e450febb72edcd803d9ba96a8c9ef2e6fc8067170',osha
assert len(raw)==399160
lines=raw.decode('utf-8').split('\n')
assert len(lines)==63 and lines[0].startswith('fact_id\t'),len(lines)
add=('⑩ 【R214 · CRT locale helper 与分类表基址订正】'
 '**基址订正（实为 0x87c480，不是 0x87c484）**：0x87c480 直引 0 处、0x87c484 直引 16 处（含 0x7cdb72 的 [eax*4+0x87c484]），'
 '但只有以 0x87c480 为基址才能解出 6 条合法 name/cur/cb 三元组（记录 +0 名串、+4 cur 槽、+8 回调、步长 12）；'
 '反证：以 0x87c484 为基址时 +0 列退化为 {0,"C","C","C","C","C"} 且回调列整体错位，故 0x87c484 只是第 1 条记录的 +4 槽。'
 '**locale 字符类型三兄弟**：0x7d9729（117 条 / 318 B / 1 ret，CFG 口径）与 0x7d10c2（177 条 / 511 B / 1 ret）'
 '各自三态缓存槽 [0xb78568]（写 1 @0x7d9793、读 1 @0x7d974f）/ [0xb782cc]（写 2 @0x7d110e、0x7d112e；读 2 @0x7d10ea、0x7d114d），'
 'E8 目标分别 {0x7ca650,0x7d75e0} 与 {0x7ca650,0x7d12e6}，IAT 调用分别 6 处（GetStringTypeW/A ×2 + MultiByteToWideChar ×2 + 探针）'
 '与 9 处（LCMapStringW ×4 / LCMapStringA ×2 / MultiByteToWideChar ×2 / WideCharToMultiByte ×1）；'
 '两者 E8 调用者分别恰 3 个（0x7d136f/0x7d376f/0x7d6bb9）与恰 6 个（0x7c98e7/0x7cb106/0x7d3793/0x7d37bb/0x7dd089/0x7dd0b7），'
 '且全文件 0 处 dword 立即数引用 ⇒ 无函数指针表入口。**LC_CTYPE 回调 0x7d6aa2**（197 条 / 581 B / 1 ret）'
 '先用 GetLocaleInfoW(0x1004,@0xb782b0) 初始化 ANSI 代码页槽，再 GetCPInfo([0xb782b0]) 取 MaxCharSize/LeadByte，'
 '按 0x100 项以 word 步长填 [0x87c590] 宽字符类型表（0x100 项循环 0x7d6b45..0x7d6b4e，前导字节区间写 0x8000 @0x7d6c29），'
 '体内 E8 含 0x7daf28（0x7d6ada）、0x7d9729（0x7d6bb9）、0x7da0f1（0x7d6bea）；静态回退表 [0x87c590]=[0x87c594]=0x87c59a。'
 '**口径声明（必读）**：0x7d9729/0x7d10c2 的 117/177 是「从入口沿 CFG 可达」口径；'
 '同字节范围内的线性解码为 123 条 / 329 B / 2 ret（多出 SEH funclet 0x7d9822..0x7d982b）'
 '与 193 条 / 548 B / 3 ret（多出 0x7d11d2..0x7d11e2、0x7d1286..0x7d1295），两数不可互代；'
 '且 0xc3 字节计数不可代替 ret 条数（0x7d9729..0x7d9872 内 7 个 0xc3 字节而只有 2 条真 ret）。')
out=[];hit=0
for ln in lines:
    if ln.startswith('F61\t'):
        # 追加到第 2 列（statement）末尾：插在第二个 tab 之前
        i=ln.index('\t'); j=ln.index('\t',i+1)
        out.append(ln[:j]+add+ln[j:]); hit+=1
    else:
        out.append(ln)
assert hit==1,hit
new='\n'.join(out)
os.makedirs(NEWDIR,exist_ok=True)
p=NEWDIR+'/FACT_INDEX.tsv'
assert not os.path.exists(p),'target exists'
open(p,'wb').write(new.encode('utf-8'))
nb=os.path.getsize(p); nsha=hashlib.sha256(open(p,'rb').read()).hexdigest()
# 守恒：其余 61 行逐字节不变
a=raw.decode().split('\n'); b=new.split('\n')
assert len(a)==len(b)
diff=[(i,len(a[i]),len(b[i])) for i in range(len(a)) if a[i]!=b[i]]
print('changed rows=%s (only F61 expected)'%[(a[i].split('\t')[0],la,lb) for i,la,lb in diff])
assert len(diff)==1 and a[diff[0][0]].startswith('F61\t')
o=a[diff[0][0]]; n2=b[diff[0][0]]
i=o.index('\t'); j=o.index('\t',i+1)
assert n2==o[:j]+add+o[j:] and n2.startswith(o[:j]) and n2.endswith(o[j:])
assert b[diff[0][0]].count('\t')==4
import csv,io
rr=list(csv.reader(io.StringIO(new),delimiter='\t'))
f61=[r for r in rr if r and r[0]=='F61'][0]
print('F61 cols=%d stmt_chars=%d stmt_bytes=%d lim_bytes=%d'%(len(f61),len(f61[1]),len(f61[1].encode()),len(f61[4].encode())))
print('V623 sha %s bytes %d delta_bytes %d'%(nsha,nb,nb-len(raw)))
open(ROOT+'/_r214/p1_out.txt','w').write('%s %d %s %d\n'%(osha,len(raw),nsha,nb))
print('OK')
