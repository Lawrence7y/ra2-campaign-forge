# R77-FALSIFY-1

## 判据原文

扫描根目录内所有 basename 以 .py 结尾、且 os.path.isfile 为真的路径（跟随文件符号链接，不跟随目录符号链接）。对每个路径读取原始 bytes，交给内建 compile(data, path, exec)；只要抛出任何 BaseException 子类即记为语法编译失败，并落盘异常类型、行号、消息。读取失败的字节级异常也记入失败桶，不静默丢弃。全库分母为扫描时该集合的实际基数。

取舍理由：以文件后缀加 isfile 定义文本文件集合，不靠内容猜语言；以 compile 而非人工文本规则判定语法，等于用 CPython 解析器作为判据。捕获 BaseException 而非只抓 SyntaxError，是为了让非语法型异常（例如编码问题）也进入失败清单，并在异常分布里暴露出来。

## 第 1 步：自测算子与主扫描

算子：_r77/audit/falsify1_r77.py。扫描命令：

python3 _r77/audit/falsify1_r77.py --root . --exclude-dir ./_r77

排除 ./_r77 的原因：该目录是本任务产物所在，纳入会把审计员自己写的算子算进分母，属于自指污染。排除后实测 .py 文件总数 964（本机 Python 3.13）。未排除时实测 966，失败数仍为 1。

主扫描失败数 1，失败清单（路径、首个报错行号、报错文本前 60 字节）：

路径：lead/codex_round_20261030/XVERIFY_B_20261101/_boot_b04_master.py
首个报错行号：230
报错文本前 60 字节：closing parenthesis ']' does not match opening parenthesis '

该路径满足文本文件判据：文件名后缀为 .py，os.path.isfile 为真，原始 bytes 被 compile 接受进入解析阶段（在解析时抛 SyntaxError，而不是读取阶段抛异常）。

## 第 2 步：三条控制

(a) 合成必失败文件（括号不配对）：def broken(: / newline / four spaces pass。算子报 SyntaxError，行 1，偏移 12，消息 invalid syntax (must_fail.py, line 1)。符合预期：算子确实报失败。

(b) 合成合法文件：def okay(): / newline / four spaces return 42。算子返回 None，即报通过。符合预期。

(c) 异常类型分布（全部 .py 文件，排除 ./_r77）：SyntaxError 1 个，其它类型 0 个。分布只有一行不代表算子只抓一种：捕获子句是 BaseException，且控制 (a) 与真实失败都给出了 SyntaxError 实例；其它异常类型计数为 0 是本次全库的实际观测值，不是过滤器造成的。读取异常桶的键为 read:类型名，本次未出现。

## 第 3 步：裁定

断言原文包含三个子命题：全库 952 个 .py、失败恰好 1 个、失败文件是上述路径且首错在 230 行。实测总数 964，不是 952；另两项均实测成立。由于断言是合取命题，其整体不成立。

结论：BROKEN
