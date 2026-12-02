# R268 执行卡 A 独立复算报告

## 输入与取证规模

- 可执行文件: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 反汇编文本: /tmp/r268_text.dis
- sha256(gamemd.exe): 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256(r268_text.dis): 8ab7fe4ec2248c8f756d877104c11d13175a73ef9d52a14bbeeb274de6fd8194
- 反汇编文本行数: 1392528；解析指令条数: 1392516
- .text 判定区间: 0x401000..0x7e038d (左闭右开)
- 数据文件实际大小: 0x49a110；随机采样/伪表有效 VA 上界 0x89a110（文件被截断，非 0x812000+0x367be4）
- 函数标签解析: 仅识别到 1 个 `^addr <name>:` 标签（0x401000），因此主张6按主会话定义的“最大且不大于站点的表项”启发式归属计算，不用 objdump 标签。
- 产物目录: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_cards/_r268/work_A

## 主张逐条判定

| 主张 | 判定 | 实测数字 |
|---|---|---|
| 1 连续指针表 | TRUE | 表项数 3945；首项 0x0；后 3944 项落 .text 3944/3944；严格单调递增=True；去重后 3944 项 |
| 2 驱动函数 0x7cbdaf | TRUE | 0x7cbdaf 处 mov 0x87beb8=True；0x7cbdaf..0x7cbdbf 间接 call *eax=True；函数内调用 0x7cbed3 次数=2；全 .text 调用 0x7cbed3 次数=4；调用站点=['0x7cbdc4', '0x7cbdd3'] |
| 3 遍历器 0x7cbed3 | TRUE | 间接 call *=True；add $0x4=True；cmp=True；test=True；向后跳转循环=True |
| 4 四个函数无直接 call | TRUE | 0x4069f0=0, 0x406a30=0, 0x406a60=0, 0x406a90=0；0x406900..0x4069ff 全部 call 站点=0；表内 0 基索引={'0x4069f0': [20], '0x406a30': [21], '0x406a60': [22], '0x406a90': [23]} |
| 5 五个地址不在表内 | TRUE | 检出在表内=[]；不在表内=['0x406de0', '0x406b10', '0x402c70', '0x5b3c20', '0x401000'] |
| 6 0x4cad50/0x4cade0 站点归属 | TRUE | 0x4cad50: 站点 255，最近表项落表 255/255 (100.00%)；0x4cade0: 站点 511，最近表项落表 511/511 (100.00%)；两目标按最近表项归属均 100% |

## 反向对照四组数字

| 对照 | 落 .text 项数 | 说明 |
|---|---|---|
| 真实表基址 0x812000 | 3944 | 3945 dword，含首项 0；非零项 3944 |
| 基址 +4 -> 0x812004 | 3944 | 同长度 3945 dword |
| 基址 -4 -> 0x811ffc | 3943 | 同长度 3945 dword |
| 伪表 0x81a000 | 127 | 同长度 3945 dword |
| 随机 500 个 .data dword | 83 / 500 (16.60%) | seed=268，VA 有效范围 0x812000..0x89a110 |
| 表项前一字节白名单 | 3944 / 3944 (100.00%) | 白名单 c3,c2,90,cc,00；逐项取 VA-1 处的物理字节 |

## 关键证据摘录

驱动函数 0x7cbdaf..0x7cbdf8:

      7cbdaf:	mov    0x87beb8,%eax
      7cbdb4:	test   %eax,%eax
      7cbdb6:	je     0x7cbdba
      7cbdb8:	call   *%eax
      7cbdba:	push   $0x815dbc
      7cbdbf:	push   $0x815da8
      7cbdc4:	call   0x7cbed3
      7cbdc9:	push   $0x815da4
      7cbdce:	push   $0x812000
      7cbdd3:	call   0x7cbed3
      7cbdd8:	add    $0x10,%esp
      7cbddb:	ret
      7cbddc:	push   $0x0
      7cbdde:	push   $0x0
      7cbde0:	push   0xc(%esp)
      7cbde4:	call   0x7cbe1c
      7cbde9:	add    $0xc,%esp
      7cbdec:	ret
      7cbded:	push   $0x0
      7cbdef:	push   $0x1
      7cbdf1:	push   0xc(%esp)
      7cbdf5:	call   0x7cbe1c

遍历器 0x7cbed3..0x7cbf80:
      7cbed3:	push   %esi
      7cbed4:	mov    0x8(%esp),%esi
      7cbed8:	cmp    0xc(%esp),%esi
      7cbedc:	jae    0x7cbeeb
      7cbede:	mov    (%esi),%eax
      7cbee0:	test   %eax,%eax
      7cbee2:	je     0x7cbee6
      7cbee4:	call   *%eax
      7cbee6:	add    $0x4,%esi
      7cbee9:	jmp    0x7cbed8
      7cbeeb:	pop    %esi
      7cbeec:	ret

## 我不同意主会话的地方

无
