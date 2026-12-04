import pefile
p=r"D:\Program Files\jkchess\Game\x64\package\jkchess_hdBase.dll"
pe=pefile.PE(p,fast_load=True)
try:
 ex=pe.DIRECTORY_ENTRY_EXPORT.symbols
 print('exports',len(ex))
 for e in ex[:100]: print(e.ordinal, e.name.decode() if e.name else None)
except Exception as e: print('no exports',e)
