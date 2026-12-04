from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if (t.dport==10012 or t.sport==10012) and Raw in pk: st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
for key,data in st.items():
 d=bytes(data);c=[]
 for o in range(min(10000,len(d)-20)):
  ver=d[o+1];cmd=d[o+2];km=d[o+3];enc=d[o+4];comp=d[o+5]
  if ver<=3 and km<=3 and enc<=2 and comp<=2:
   pl=int.from_bytes(d[o+6:o+8],'little');dl=int.from_bytes(d[o+8:o+12],'little')
   if 20<=pl<=2000 and dl<2000000:c.append((o,ver,cmd,km,enc,comp,pl,dl))
 print(key,"len",len(d),"cands",len(c),c[:10])
