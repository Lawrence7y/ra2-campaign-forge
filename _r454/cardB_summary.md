# R454 Card B summary

- generated: 2026-12-06T13:15:42.433112+00:00
- exe: `ra2bench/gamemd.exe`
- exe_sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- target: `0x7CF7E8`

## Independent verdict

- three call sites (0x7C9406, 0x7D0FD8, 0x7D101C) all real E8 rel32 calls to 0x7CF7E8: **YES**
- exact byte-pattern call hits to 0x7CF7E8: **3**
- positive control (byte-pattern exact hit >=1): **PASS**
- negative controls (VA+1 and VA+0x10 at each site give 0 hits): **PASS**
- 0x7CF7E8 `[reg+0xC]` accesses: total=13, read=9, write=4, rw=0
- `[ecx+0xC]` specifically: 007CF7FB sub esi, dword ptr [ecx + 0xc] (read)
- ecx+0xC read-only (within disassembled function): **YES**
- static determinable initializer writer for object field `[ecx+0xC]` in 0x7CF7E8: **NO**

Note: `[ebp+0xC]` writes are stack-local spill slots, not writes to the object pointed to by the function argument. The only object-level `[ecx+0xC]` access is a read at 0x7CF7FB.

## Evidence files

- `_r454/cardB_evidence.txt` (426 lines, sha256=769337d1ff7e967d10a641dded81638198f06d073e3b09b86ac4e85bd9dae389)
- `_r454/cardB_summary.md`

## Reproduce

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 - <<'PY'
# same single-command evidence script as dispatched; outputs _r454/cardB_evidence.txt and cardB_summary.md
PY
```
