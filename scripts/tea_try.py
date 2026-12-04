import struct, sys, string
from scapy.all import sniff, IP, TCP, Raw
from scapy.sessions import TCPSession
from collections import defaultdict

def tea_decrypt(block, key, rounds=13, sum0=0xf1bbcdc8, init_add=5):
    v0,v1=struct.unpack('>II',block)
    k=list(struct.unpack('>IIII',key))
    delta=0x9e3779b9; s=sum0
    for _ in range(init_add): s=(s+delta)&0xffffffff
    for _ in range(rounds):
        v1=(v1-((((v0<<4)&0xffffffff)+k[2]) ^ (v0+s) ^ ((v0>>5)+k[3])))&0xffffffff
        v0=(v0-((((v1<<4)&0xffffffff)+k[0]) ^ (v1+s) ^ ((v1>>5)+k[1])))&0xffffffff
        s=(s-delta)&0xffffffff
    return struct.pack('>II',v0,v1)

def score(b):
    if not b:return 0
    printable=sum(1 for c in b if 32<=c<127 or c in (9,10,13))
    try:
        b.decode('utf-8'); utf=1
    except: utf=0
    return printable/len(b)+utf*0.5

p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng"
streams=defaultdict(bytearray)
for pk in sniff(offline=p, session=TCPSession):
    if IP not in pk or TCP not in pk: continue
    ip=pk[IP]; t=pk[TCP]
    if t.sport==20008 and Raw in pk: streams[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(streams.values())))
ln=int.from_bytes(data[:4],'big'); body=data[4:4+ln]
print("body",len(body),body[:16].hex())
zsd=bytes.fromhex('01020000aabcdef0a13ca905fd458784ddecd075f50fa02ac123cbd94ef0')
keys={
 'zsd_first16':zsd[:16],'zsd_last16':zsd[-16:],'zsd_mid16':zsd[4:20],
 'user_key_le':struct.pack('<Q',5865387891400996049),'user_key_be':struct.pack('>Q',5865387891400996049),
 'uid_ascii':b'YOUR_UIN'.ljust(16,b'\0'),'zsd_ascii16':b'01020000aabcdef0',
}
# augment 8-byte keys to 16
for kname,k in list(keys.items()):
    if len(k)<16: keys[kname]= (k*2)[:16]
keys={k:v for k,v in keys.items() if len(v)==16}
for kname,k in keys.items():
    for off in [0,4,8,12,14,16,18,20]:
        b=body[off:]; b=b[:len(b)//8*8]
        if len(b)<16: continue
        out=bytearray()
        for i in range(0,len(b),8): out+=tea_decrypt(b[i:i+8],k)
        sc=score(out)
        if sc>0.6:
            print("KEY",kname,"off",off,"score",round(sc,2),"head",out[:160], "hex",out[:32].hex())
