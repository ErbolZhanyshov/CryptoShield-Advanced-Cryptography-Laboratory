"""Small repeatable AES-GCM throughput benchmark."""
import os, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def aes_benchmark(mib=1, repeats=5):
    if not 1 <= mib <= 64: raise ValueError("Veri boyutu 1 ile 64 MiB arasında olmalıdır.")
    data=os.urandom(mib*1024*1024); key=os.urandom(32); aes=AESGCM(key)
    durations=[]
    for _ in range(repeats):
        nonce=os.urandom(12); start=time.perf_counter()
        encrypted=aes.encrypt(nonce,data,None)
        aes.decrypt(nonce,encrypted,None)
        durations.append(time.perf_counter()-start)
    avg=sum(durations)/len(durations)
    return {"size_mib":mib,"repeats":repeats,"avg_seconds":avg,
            "throughput_mib_s":(mib*2)/avg,"min_seconds":min(durations),"max_seconds":max(durations)}
