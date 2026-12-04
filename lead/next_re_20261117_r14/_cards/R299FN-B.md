R299 Card B - independently resolve the two IAT thunks and the string-like arguments in 0x7cbe1c

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not disassemble whole .text with detail enabled. Use only PE import metadata, bounded PE byte reads and the prepared corpus.

Question: The body at 0x7cbe1c calls dword ptr [0x7e11a4] at 0x7cbe31 and dword ptr [0x7e11b0] at 0x7cbe38, then calls 0x7cbed3 twice with pushed immediates 0x815dc0, 0x815dd0, 0x815dd4 and 0x815ddc. Are the two imports GetProcAddress or module helpers, or process-lifecycle calls, and are the four immediates printable strings, RTTI objects or something else. Which observable facts distinguish these explanations.

Hypotheses:
H1: the thunks are GetProcAddress and a module helper; the immediates are printable symbol names.
H2: the thunks are process-lifecycle calls and the immediates are non-printable structured objects such as RTTI class records.
H3: the thunks are unrelated I/O calls and the immediates are raw integer flags.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

Method and once-only evidence command:
Write one Python script under /home/t628/projects/ra2-campaign-forge/_r299/cardB/ that emits all output in one command to result.txt. In that one script: (1) verify corpus and PE hashes and row count; (2) parse PE import descriptors and import-by-name and import-by-ordinal tables from raw bytes without depending on a library import parser, mapping the IAT slot addresses 0x7e11a4 and 0x7e11b0 back to their OriginalFirstThunk names and owning DLL, and explicitly report the names for slots 0x7e1250 and 0x7e1240 as positive controls for GetProcAddress and GetModuleHandleA; (3) emit 48 byte PE windows and section names for 0x7e11a4, 0x7e11b0, 0x7e1250 and 0x7e1240; (4) emit 128 byte PE windows at 0x815dc0, 0x815dd0, 0x815dd4 and 0x815ddc with the full raw hex bytes, printable ASCII rendering, and all embedded null-terminated ASCII strings of length at least 4; (5) for each of the four immediate addresses attempt pointer interpretation by reading the first four bytes as a little-endian VA, check whether the result falls in a loaded section, and emit a 32 byte PE window and printable rendering at each such target; (6) emit the corpus window from 0x7cbe1c through 0x7cbeae and the push and call rows that use the four immediates; (7) emit positive controls that the import name at 0x7e1250 is GetProcAddress, that 0x815dd0 contains an ASCII substring beginning with question mark A V, and that the corpus rows at 0x7cbe31 and 0x7cbe38 exist; emit negative controls that fake slots 0x7e11a5 and 0x7e11b1 are not listed as import addresses and that the four immediate windows have no long printable English sentence; (8) hash all emitted lines and print result sha256. Never estimate. All numbers from emitted data only.

Verdict discipline:
Choose H1, H2 or H3. State the exact distinguishing observation with address and raw byte sequence. If a target is outside any section, say so. Do not infer runtime values or ownership. No guessed numbers.

Final files under _r299/cardB/: evidence.py, result.txt and SUMMARY_B.md with verdict, raw import mapping, byte windows, corpus controls, hashes and requested versus actual turn count if available. All files LF only, zero CR bytes and zero backtick characters.
