# Algorithm Notes

## AES-256-GCM
AES is a symmetric block cipher standardized by NIST. GCM combines counter-mode encryption with authentication. The 256-bit key provides the selected AES key size; a 96-bit nonce is generated uniquely for each encryption under a key. Reusing a GCM nonce with the same key can catastrophically damage security.

## RSA-OAEP
RSA is an asymmetric public-key algorithm. OAEP with SHA-256 is used here to encrypt only a short random AES key. It is not used to encrypt large files directly.

## RSA-PSS
A digital signature is generated with the sender's private key and verified with the corresponding public key. A valid signature establishes that the signed bytes match and were signed by the holder of the private key; identity still depends on trusting the public-key binding.

## SHA-256 and HMAC
SHA-256 maps arbitrary input to a 256-bit digest. It is not encryption and cannot be decrypted. HMAC combines a cryptographic hash with a secret key to authenticate a message.

## PBKDF2
PBKDF2 derives a key from a password and random salt using repeated HMAC operations. A fresh salt prevents identical passwords from deriving identical keys across encryptions.

## Classical ciphers and cryptanalysis
Caesar, Atbash and Vigenère demonstrate substitution-based historical methods. Brute-force and letter-frequency analysis show why simple classical ciphers are vulnerable.

## Shannon entropy
For symbol probabilities p(i), H(X) = -Σ p(i) log₂ p(i). The application computes empirical character entropy. It is a statistical description, not a direct measurement of cryptographic security.

## LSB steganography
The least significant bit of RGB channel values is modified to encode message bits. This can be destroyed by resizing, recompression or format conversion. It hides data but does not encrypt it.
