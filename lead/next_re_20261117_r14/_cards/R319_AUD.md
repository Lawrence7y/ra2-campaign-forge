# R319 Card AUD: Independent audit of arena threshold and free-list layout

Task ID: R319AUD
Role: auditor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: Independently verify the claims that the 0x87c584 arena threshold has no direct E8/E9 callers of its getter and setter at 0x7cf762 and 0x7cf768, and that the sub-arena initializer links 0x1000-byte rows up to a 0x7000-byte bound.

Target evidence directories: /home/t628/projects/ra2-campaign-forge/_r319/cardA/ and /home/t628/projects/ra2-campaign-forge/_r319/cardB/ when present. Target binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe.

Do not trust the executor outputs. Recompute independently from raw bytes:
- SHA256 of gamemd.exe and PE anchors for .text, .rdata and .data;
- exact byte rows and disassembly for 0x7cf762, 0x7cf768, 0x7cf776 and 0x7cf778;
- every raw dword hit of 0x87c584 and classification of load versus store;
- raw E8 and E9 rel32 reference counts targeting 0x7cf762 and 0x7cf768;
- exact disassembly and immediate bytes from 0x7cfeea through 0x7cff75;
- pefile-resolved import name for IAT 0x7e1294;
- positive and negative controls, including fake tokens 0x87c585 and 0x7cf769 and a wrong E8 target.

Use capstone detail=True only on small windows. For wider scans use raw bytes or disasm_lite. Report every claim as PASS or FAIL with the exact measured value. One command should output all checks. All scripts in /home/t628/projects/ra2-campaign-forge/_r319/audit/ and all numbers must be measured, never estimated. No backticks in card or report.
