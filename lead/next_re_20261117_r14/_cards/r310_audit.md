# R310 Cross-family Auditor: independent check of both R310 questions

Role: auditor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

You are the independent auditor. Write _r310/audit/audit.py and run it once to emit _r310/audit/audit_out.txt and _r310/audit/AUDIT.md. Stream _r281_lead/insn.tsv once and use bounded PE reads only. Do not trust card verdicts; derive both answers yourself from raw TSV and PE bytes.

Verify the same three corpus hashes and TSV row count. Independently recompute: direct call xref counts and complete lists for 0x7cd960, 0x7cd989, 0x7d1386, 0x7d13da, 0x7d13f8 and 0x7d140b; strict body rows of 0x7d1386 and 0x7d13da through their rets; the 0x87c7a8 reference sequence; little-endian dwords at 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec; every operand row containing 0x87cb20 or the four slot dwords; strict body rows of 0x7d13f8 and 0x7d140b; PE byte anchors at 0x7cd87a, 0x7d1386, 0x7d13da, 0x7d13fc, 0x7d1403 and the four slot data offsets.

Compare with Q1 and Q2 verdicts in _r310/cardA/SUMMARY_A.md and _r310/cardB/SUMMARY_B.md if present, and record AGREE or DISAGREE with specific differing rows. Record actual turn count. Use only HY4 Flash Free or HY4 Flash. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates or FACT_INDEX.
