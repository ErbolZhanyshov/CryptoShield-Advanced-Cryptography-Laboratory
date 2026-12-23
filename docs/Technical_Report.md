# CryptoShield — Technical Report

## 1. Problem definition
The project demonstrates how confidentiality, integrity and authentication can be combined in a desktop file-security workflow.

## 2. Design
The application separates the graphical interface (`ui`) from cryptographic and analytical modules (`crypto`). This separation improves maintainability and testability.

## 3. Hybrid encryption workflow
1. Generate a fresh random 256-bit AES key.
2. Encrypt file bytes with AES-256-GCM and a fresh 96-bit nonce.
3. Wrap the AES key using the recipient RSA public key with OAEP-SHA256.
4. Serialize the algorithm metadata, nonce, wrapped key and ciphertext.
5. Sign the serialized payload using the sender RSA private key with PSS-SHA256.
6. On receipt, verify the signature before unwrapping the AES key and decrypting the file.

The demonstration uses one locally loaded key pair for both roles. A deployed multi-user system must separate sender signing keys from recipient encryption keys and authenticate public keys.

## 4. Security properties
- AES-GCM provides authenticated encryption.
- RSA-OAEP provides secure key encapsulation for the small AES key, not bulk file encryption.
- RSA-PSS provides digital signature verification.
- SHA-256 produces a digest; HMAC-SHA256 authenticates messages with a shared secret.
- PBKDF2 slows password guessing by applying repeated HMAC-SHA256 operations.

## 5. Testing
Automated tests cover AES round-trip and wrong-password rejection, RSA-OAEP round-trip, digital signature verification and tamper rejection, hybrid file round-trip and tamper rejection, and classical cipher examples.

## 6. Performance evaluation
The benchmark reports local AES-GCM encrypt/decrypt throughput for a configurable in-memory data size and repeat count. Results depend on hardware, operating system and library implementation.

## 7. Limitations
This is an educational application, not a production key-management platform. It does not implement certificates, revocation, a hardware security module, secure memory wiping or a network protocol.
