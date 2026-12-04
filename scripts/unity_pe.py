import pefile, re
p=r"D:\Program Files\jkchess\Game\x64\package\UnityPlayer.dll"
pe=pefile.PE(p,fast_load=True)
print("image",hex(pe.OPTIONAL_HEADER.ImageBase))
for s in pe.sections:
    print(s.Name.rstrip(b'\x00'),hex(s.VirtualAddress),hex(s.SizeOfRawData))
try:
    exps=pe.DIRECTORY_ENTRY_EXPORT.symbols
    print("exports",len(exps))
    for e in exps:
        n=e.name.decode('latin1','ignore') if e.name else ''
        if 'LQT' in n or 'Crypto' in n or 'Decrypt' in n or 'Encrypt' in n:
            print(hex(e.address),n)
except Exception as e: print("no export dir",e)
b=open(p,'rb').read()
for needle in [b'LQTCryptoUtil',b'Decrypt_Internal',b'Encrypt_Internal']:
    print(needle,b.find(needle))
