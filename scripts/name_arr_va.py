import struct, pefile
p=r"D:\Program Files\jkchess\Game\x64\package\UnityPlayer.dll"; b=open(p,'rb').read(); pe=pefile.PE(p,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
s=next(x for x in pe.sections if x.Name.rstrip(b'\x00')==b'.rdata'); ro=s.PointerToRawData; va0=base+s.VirtualAddress
def va(fo): return va0+(fo-ro)
def fo(v): return ro+(v-va0)
def qv(v): return struct.unpack_from('<Q',b,fo(v))[0]
name_arr_fo=0x1accc38; name_arr_va=va(name_arr_fo)
print("name arr VA",hex(name_arr_va),"q",hex(qv(name_arr_va)))
pat=struct.pack('<Q',name_arr_va); hits=[]; pos=0
while True:
    i=b.find(pat,pos)
    if i<0: break
    hits.append(i); pos=i+1
print("ptr hits",len(hits),[hex(x) for x in hits[:10]])
for i in hits[:3]: print(hex(i),hex(va(i)),b[i-16:i+48].hex())
# string VA for Decrypt
idx=b.find(b'UnityEngine.LQTCryptoUtil::Decrypt_Internal')
print("string fo",hex(idx),"VA",hex(va(idx)))
