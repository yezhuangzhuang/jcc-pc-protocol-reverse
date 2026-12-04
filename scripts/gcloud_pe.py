import pefile, struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True); b=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
print("base",hex(base))
for s in pe.sections: print(s.Name.rstrip(b'\x00'),hex(s.PointerToRawData),hex(s.VirtualAddress),hex(s.SizeOfRawData))
for needle in [b'GCloud::TDRCRYPT::tdrcrypt::Decrypt', b'GCloud::TDRCRYPT::tdrcrypt::Encrypt', b'SetKeyInfo', b'[TEST] szEncKey']:
    i=b.find(needle); print("\n",needle,"off",hex(i) if i>=0 else None)
    if i>=0:
        for s in pe.sections:
            if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData:
                va=base+s.VirtualAddress+(i-s.PointerToRawData); print("VA",hex(va),"sec",s.Name); break
