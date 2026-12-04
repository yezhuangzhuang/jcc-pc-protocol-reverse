import struct
p=r"D:\Program Files\jkchess\Game\x64\package\UnityPlayer.dll"
b=open(p,'rb').read()
for off in range(0x1accc00,0x1accd00,8):
    q=struct.unpack_from('<Q',b,off)[0]
    sec=''
    if 0x180001000<=q<0x1801a4400: sec='TEXT'
    elif 0x1819e5000<=q<0x1819e5000+0x3b6200: sec='RDATA'
    elif 0x181d9c000<=q<0x181d9c000+0x4e400: sec='DATA'
    print(hex(off),hex(q),sec)
