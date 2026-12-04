import ctypes,os
from ctypes import wintypes as w
dbg=ctypes.WinDLL(r"C:\Program Files\WindowsApps\Microsoft.WinDbg_1.2612.1001.0_x64__8wekyb3d8bbwe\amd64\dbghelp.dll",use_last_error=True)
class GUID(ctypes.Structure): _fields_=[('Data1',w.DWORD),('Data2',w.WORD),('Data3',w.WORD),('Data4',ctypes.c_ubyte*8)]
class MODINFO(ctypes.Structure):
 _fields_=[('SizeOfStruct',w.DWORD),('BaseOfDll',w.DWORD64),('ImageSize',w.DWORD),('CheckSum',w.DWORD),('TimeDateStamp',w.DWORD),('Signature',w.DWORD),('PdbSig',GUID),('PdbSig70',GUID),('PdbAge',w.DWORD),('PdbLoaded',w.BOOL),('PdbFileName',w.WCHAR*260)]
h=0x1001
print('init',dbg.SymInitializeW(h,None,False),ctypes.get_last_error())
p=r"C:\Windows\System32\ntoskrnl.exe"
print('load',dbg.SymLoadModuleExW(h,0,p,None,0x140000000,0,0,0),ctypes.get_last_error())
mi=MODINFO();mi.SizeOfStruct=ctypes.sizeof(mi)
ok=dbg.SymGetModuleInfoW64(h,0x140000000,ctypes.byref(mi))
print('info',ok,'err',ctypes.get_last_error(),'pdb',mi.PdbFileName,'sig',mi.PdbSig.Data1,'age',mi.PdbAge,'ts',hex(mi.TimeDateStamp))
