# -*- coding: utf-8 -*-
"""Read-only reconnaissance of JCC binaries for protocol/string clues."""
from __future__ import annotations
import re
import sys
from collections import Counter

FILES = [
    r"D:\Program Files\jkchess\Game\x64\package\GameAssembly.dll",
    r"D:\Program Files\jkchess\Game\x64\package\jkchess_hdBase.dll",
    r"D:\Program Files\jkchess\Game\jkchess_hd_Data\il2cpp_data\Metadata\global-metadata.dat",
]
TERMS = [b"TAC_", b"LockStep", b"FrameSync", b"Decrypt", b"Encrypt", b"TcpEnc", b"TcpKey",
         b"AES", b"XXTEA", b"zlib", b"LZ4", b"BattleRecord", b"Replay", b"Protobuf", b"ProtoBuf",
         b"RoomInfo", b"GameOver", b"UserOut", b"MatchRank"]

def strings(b, minlen=4):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, b):
        out.append(m.group(0))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, b):
        try:
            out.append(m.group(0).decode("utf-16le", "ignore").encode("ascii", "ignore"))
        except Exception:
            pass
    return out

for p in FILES:
    print("\n====", p)
    try:
        b = open(p, "rb").read()
    except OSError as e:
        print("ERR", e)
        continue
    print("bytes", len(b))
    for t in TERMS:
        print(t.decode("latin1"), b.count(t))
    ss = strings(b, 5)
    print("strings", len(ss))
    for t in TERMS:
        hits = [s for s in ss if t.lower() in s.lower()]
        if hits:
            print("\n--", t.decode("latin1"), len(hits))
            for s in hits[:30]:
                print(s[:220].decode("latin1", "replace"))
