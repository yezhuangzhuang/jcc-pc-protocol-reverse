import pefile, re, os
for p in [r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll", r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloudCore.dll"]:
    print("\n==",p,os.path.getsize(p))
    pe=pefile.PE(p,fast_load=True)
    try:
        exps=pe.DIRECTORY_ENTRY_EXPORT.symbols
        print("exports",len(exps))
        for e in exps:
            n=e.name.decode('latin1','ignore') if e.name else ''
            if re.search(r'(?i)lockstep|replay|record|encrypt|decrypt|crypt|login|room|frame',n): print(hex(e.address),n)
    except Exception as e: print("no exp",e)
    b=open(p,'rb').read()
    for term in [b'gcloud_lockstep',b'lockstep',b'Replay',b'replay',b'Decrypt',b'Encrypt',b'AES',b'LQT']:
        print(term.decode(),b.count(term))
