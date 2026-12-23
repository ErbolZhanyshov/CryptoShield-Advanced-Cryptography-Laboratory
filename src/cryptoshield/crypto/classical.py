"""Classical teaching ciphers and basic cryptanalysis."""
from collections import Counter
import math, string, secrets

def caesar(text, shift):
    out=[]
    for c in text:
        if "a" <= c <= "z": out.append(chr((ord(c)-97+shift)%26+97))
        elif "A" <= c <= "Z": out.append(chr((ord(c)-65+shift)%26+65))
        else: out.append(c)
    return "".join(out)

def atbash(text):
    out=[]
    for c in text:
        if "a" <= c <= "z": out.append(chr(122-(ord(c)-97)))
        elif "A" <= c <= "Z": out.append(chr(90-(ord(c)-65)))
        else: out.append(c)
    return "".join(out)

def vigenere(text, key, decrypt=False):
    key="".join(c.lower() for c in key if c.isalpha())
    if not key: raise ValueError("Vigenère anahtarı en az bir harf içermelidir.")
    out=[]; j=0
    for c in text:
        if c.isalpha() and c.isascii():
            base=65 if c.isupper() else 97
            shift=ord(key[j%len(key)])-97
            if decrypt: shift=-shift
            out.append(chr((ord(c)-base+shift)%26+base)); j+=1
        else: out.append(c)
    return "".join(out)

def caesar_bruteforce(text):
    return [(s, caesar(text, -s)) for s in range(26)]

def frequency(text):
    letters=[c.upper() for c in text if c.isascii() and c.isalpha()]
    total=len(letters)
    return [(c,n,n/total*100) for c,n in Counter(letters).most_common()] if total else []

def shannon_entropy(text):
    if not text: return 0.0
    counts=Counter(text); n=len(text)
    return -sum((v/n)*math.log2(v/n) for v in counts.values())

def secure_password(length=24, symbols=True):
    if not 8 <= length <= 128: raise ValueError("Parola uzunluğu 8 ile 128 arasında olmalıdır.")
    alphabet=string.ascii_letters+string.digits+(string.punctuation if symbols else "")
    return "".join(secrets.choice(alphabet) for _ in range(length))
