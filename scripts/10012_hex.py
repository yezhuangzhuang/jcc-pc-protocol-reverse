from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if t.dport==10012 and ip.dst=='180.102.211.93':st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
d=bytes(next(iter(st.values())))
print("len",len(d))
for o in [0,10,20,30,48,62,91,102,144,199,213,242,253]:
 print(o,d[o:o+40].hex())
