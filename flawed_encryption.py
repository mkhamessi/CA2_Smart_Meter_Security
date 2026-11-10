from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import os
# Generate secret key material
master_key = os.urandom(32)

# Derive a 128-bit AES key using HKDF
hkdf = HKDF(
    algorithm=hashes.SHA256(),
    length=16,
    salt=None,
    info=b"smart-meter-1234-reading-key",
)
key = hkdf.derive(master_key)
# Create an AES-GCM encryption object
aesgcm = AESGCM(key)
# Generate a nonce using an 8-byte prefix and 4-byte counter
fixed_part = os.urandom(8)
counter = 1
nonce = fixed_part + counter.to_bytes(4, byteorder="big")
# Two smart meter readings
message1 = b"METER=1234;KWH=0042"
message2 = b"METER=1234;KWH=0099"

associated_data = b"METER=1234"

# Encrypt the first smart meter reading
ciphertext1 = aesgcm.encrypt(nonce, message1, associated_data)

# Deliberate flaw: reuse the same nonce with the same AES key
ciphertext2 = aesgcm.encrypt(nonce, message2, associated_data)

# Display the results of the flawed encryption
print("Nonce:", nonce.hex())
print("First encrypted reading:", ciphertext1.hex())
print("Second encrypted reading:", ciphertext2.hex())
with open("captured_ciphertexts.txt", "w") as file:
    file.write(ciphertext1.hex() + "\n")
    file.write(ciphertext2.hex() + "\n")
