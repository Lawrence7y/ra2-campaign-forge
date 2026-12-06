# S380 R380 Card A summary

- Actual harness turn count: 20 (requested 80)
- Verdict: **H2** — Distinct families: the dword groups at 0x815da4/0x815da8/0x815dbc and 0x815dc0/0x815dd4 are pushed as two separate, non-overlapping caller ranges with incompatible bounds/content generation, even though both eventually call the same generic 0x7cbed3 dword walker.
- Distinguishing observation: One call site pushes [0x815da8,0x815dbc) and [0x815da4,0x812000) (spanning 0x815d80..0x815da0 entries), while a different call site pushes [0x815dc0,0x815dd0) and [0x815dd4,0x815ddc); the two groups are never pushed as one contiguous range to one walker call, so adjacency in .data does not imply one registration family.

## What the raw bytes show

- One caller at 0x7cbdba pushes `[0x815da8,0x815dbc)` then calls 0x7cbed3, and pushes `[0x815da4,0x812000)` then calls 0x7cbed3. The second range starts at the base 0x815da4 and spans earlier table entries 0x815d80..0x815da0, while 0x815da8..0x815dbc covers 0x815dac..0x815db8; the two walker invocations have distinct start/end bounds and zero slots separate the pointer runs.
- A different caller at 0x7cbe80 pushes `[0x815dc0,0x815dd0)` and `[0x815dd4,0x815ddc)`. These are two two-entry runs, again with zero slots at 0x815dc0 and 0x815dd4/0x815ddc defining registration boundaries.
- 0x7cbed3 is the generic `[start,end)` dword walker with zero-slot skip and indirect call via eax. 0x7caed3 is a mid-loop branch inside a different routine and does not contain the 0x7cbed3 prologue; the card's literal 0x7caed3 and 0x7cadba byte sequences actually occur at 0x7cbed3 and 0x7cbdba in this file.
- The ASCII at 0x815de8 (`.?AVFileClass@@`, `.?AVRawFileClass@@` with 0x7f9594 type-info pointers) is an RTTI-like descriptor region, not one of the five pushed pointer ranges.
- Nonzero dwords are exact instruction starts in almost all cases, but only 0x7d386a has direct E8 xrefs; several have a preceding `c3` ret and are entry candidates; the rest are indirect-only call targets. No runtime claim is made.

## Controls
All positive and negative controls: PASS.
Invariants: ALL PASS.
