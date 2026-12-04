# JCC PC Protocol Reverse (R&D, blocked)

This repository is a cleaned-up research dump of an attempt to understand the
PC client protocol of 金铲铲之战 (JCC) around ports 20008 / 10012.

It is **not** a cheat, bot, or memory-bypass toolkit. It documents static
analysis and failed dynamic attempts, and it stops at the point where the
protocol becomes inaccessible without bypassing ACE anti-cheat.

## Status

- TDR packet header structure: partially identified
- GCloud / LockStepConnector / TGCP call chain: located
- TGCP payload encryption: DH session key, not recoverable from captured traffic
- Dynamic memory read / remote thread injection: blocked by ACE
- LiveKD mirror dump of game memory: blocked by anti-cheat driver
- Final result: **blocked**; not a complete protocol implementation

## Findings

### TDR header (20 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0x00 | 1 | magic |
| 0x01 | 1 | version |
| 0x02 | 1 | cmd id |
| 0x03 | 1 | key mode |
| 0x04 | 1 | enc info |
| 0x05 | 1 | compress info |
| 0x06 | 2 | protocol length |
| 0x08 | 4 | payload length |
| 0x0C | 8 | game id |
| 0x14 | 8 | reserved |

### Call chain

    20008 / 10012
      -> GCloud::LockStepConnector
      -> TGCP API (tgcpapi_recv / tgcpapi_update / tgcpapi_start)
      -> TDR
      -> relay / lockstep payload

### Why it is blocked

- TGCP uses a DH session key; captured traffic cannot be decrypted offline
  without the client-side private key.
- ACE blocks ReadProcessMemory, NtReadVirtualMemory, VirtualAllocEx and remote
  thread LoadLibrary.
- LiveKD native live dump only exposes kernel memory; mirror dump is denied by
  the anti-cheat driver.

See docs/PARK-001.md and docs/ADR-0011-tgcp-dh-blocked.md.

## Repository layout

    docs/       decision record and blocker evidence
    scripts/    static analysis helpers (PE/xref/string/TDR parsers)
    logs/       selected Ghidra/decompiler output

## What is intentionally NOT here

- game executables or DLLs
- packet captures
- memory dumps
- account cookies / tokens
- player match data
- injection / anti-cheat bypass code
- anything that would let someone cheat in the live game

## Reproduce

The scripts are static-analysis helpers. They expect local binaries and a
Ghidra/IDA export; paths are placeholders and should be edited.

They are provided for interoperability and security research, with no warranty.
Do not use this repository to violate the game's terms of service.

## License

MIT. See LICENSE.
