from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if t.sport==20008 and Raw in pk:st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(st.values())))
cands=[]
for o in range(len(data)-20):
 ver=data[o+1];cmd=data[o+2];key=data[o+3];enc=data[o+4];comp=data[o+5]
 if ver<=3 and key<=3 and enc<=2 and comp<=2:
  pl=int.from_bytes(data[o+6:o+8],'little');dl=int.from_bytes(data[o+8:o+12],'little')
  if 20<=pl<=2000 and dl<200000:
   cands.append((o,ver,cmd,key,enc,comp,pl,dl,data[o:o+20].hex()))
print("cands",len(cands))
for x in cands[:50]:print(x)
