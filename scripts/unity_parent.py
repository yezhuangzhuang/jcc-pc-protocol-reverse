import struct
p=r"D:\Program Files\jkchess\Game\x64\package\UnityPlayer.dll"
b=open(p,'rb').read()
for va in [0x181acc988,0x181acc980,0x181acc990,0x181acc900]:
    hits=[];pos=0
    while True:
        i=b.find(struct.pack('<Q',va),pos)
        if i<0:break
        hits.append(i);pos=i+1
    print(hex(va),len(hits),[hex(x) for x in hits[:10]])
    for i in hits[:2]: print("ctx",b[i-16:i+48].hex())
