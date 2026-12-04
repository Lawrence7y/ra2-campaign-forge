R313 Card B summary (hy4 executor, static only)

VERDICT: H1

Corpus: row_count=1392706, hashes PASS; strict 0x7d140b body complete=True (38 rows); strict 0x7c9430 body complete=True (6 rows).
0x7d140b decoded body contains 8 direct/IAT calls, 0 allocation calls, 1 memory-destination mov stores; it ends with pop esi then ret at 0x7d1471.
Exact token 0x87c7a8 appears in 8 decoded rows; 1 are mov-with-memory-destination writers.
Dataflow: call 0x7d4881 -> eax -> esi at 0x7d4886 -> [esi+0x50] compared with 0x87cb20 -> allocator 0x7c9430 called at 0x7d4898 -> eax stored to [esi+0x50] at 0x7d48a0.
Allocator strict body has 0 memory-destination mov stores and 1 ret rows; vtable store present: NO.
IAT slots used in 0x7d140b: 0x7e1200=KERNEL32.dll!GetLastError; 0x7e12b8=KERNEL32.dll!TlsGetValue; 0x7e12ac=KERNEL32.dll!TlsSetValue; 0x7e11d0=KERNEL32.dll!GetCurrentThreadId; 0x7e12b4=KERNEL32.dll!SetLastError
PE anchors: 10/11 eight-byte reads match TSV.
Controls: POSITIVE=PASS NEGATIVE=PASS.

Reading: H1 - TLS get-or-create accessor; on the hot path it returns the cached object from TLS slot 0x87c7a8, and the +0x50 private table is allocated independently by 0x7c9430 at 0x7d4898 and stored at 0x7d48a0. The cold path creates the object with thread-id fields only (no vtable, no +0x50 table), so the strong constructor interpretation is refuted.

Established about 0x87c7a8: it is a TLS slot index - 0x7d1395 writes it during TLS init, and 0x7d140b uses TlsGetValue/TlsSetValue through it. Not established: object class/RTTI, +0x50 table element semantics, allocator fresh-vs-pooled behaviour, and the copy performed by 0x7d0a20 (Card A scope).
