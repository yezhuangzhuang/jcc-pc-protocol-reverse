import struct, pefile
p=r"D:\Program Files\jkchess\Game\x64\package\UnityPlayer.dll"
b=open(p,'rb').read(); pe=pefile.PE(p,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sec=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.rdata')
raw_off=sec.PointerToRawData; va_base=base+sec.VirtualAddress; size=sec.SizeOfRawData
def off(va): return raw_off+(va-va_base)
def va_of_off(o): return va_base+(o-raw_off)
def q(va): return struct.unpack_from('<Q',b,off(va))[0]
def is_ptr_str(qv):
    return va_base <= qv < va_base+size and b[off(qv):off(qv)+1] not in (b'',b'\x00') and 32<=b[off(qv)]<127
def count_names(arr_va):
    n=0
    while True:
        qv=q(arr_va+n*8)
        if not (va_base<=qv<va_base+size): break
        if not (32<=b[off(qv)]<127): break
        n+=1
        if n>5000: break
    return n
anchor=va_of_off(0x1acc988)
print("anchor",hex(anchor))
start=anchor
while True:
    qv=q(start-8)
    if is_ptr_str(qv) and count_names(qv)>=1: start-=8
    else: break
end=anchor
while True:
    qv=q(end+8)
    if is_ptr_str(qv) and count_names(qv)>=1: end+=8
    else: break
entries=(end-start)//8+1
idx=(anchor-start)//8
print("parent",hex(start),hex(end),"entries",entries,"lqt idx",idx)
cum=0; lqt_cum=None
for i in range(entries):
    arr=q(start+i*8); n=count_names(arr)
    if i==idx: lqt_cum=cum; print("lqt count",n,"cum",cum)
    cum+=n
print("total names",cum)
for ft in [0x1819e6058,0x1819e6018]:
    ptr=q(ft+lqt_cum*8)
    print("ft",hex(ft),"idx",lqt_cum,"ptr",hex(ptr))
