from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import os
# Generate a 128-bit AES key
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

# Create AES-GCM encryption object
aesgcm = AESGCM(key)
# Receiver checks authentication and replay protection
def receive_message(nonce, ciphertext, associated_data):
    global last_accepted_counter
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)
    received_counter = int.from_bytes(nonce[8:], byteorder="big")
 
    if received_counter <= last_accepted_counter:
        print("Replay detected: message rejected.")
        return None
    last_accepted_counter = received_counter
    print("Message accepted. Counter:", received_counter)
    return plaintext

# Generate an 8-byte fixed prefix for the nonce
fixed_part = os.urandom(8)
counter = 1
nonce = fixed_part + counter.to_bytes(4, byteorder="big")
counter += 1
nonce2 = fixed_part + counter.to_bytes(4, byteorder="big")
# Receiver tracks the last accepted sequence number
last_accepted_counter = 0
# Smart meter reading
message = b"METER=1234;KWH=0042"
message2 = b"METER=1234;KWH=0099"
associated_data = b"METER=1234"

# Encrypt the reading
ciphertext = aesgcm.encrypt(nonce, message, associated_data)
ciphertext2 = aesgcm.encrypt(nonce2, message2, associated_data)
def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))
# Attempt the same XOR attack against the correct implementation
attempted_recovery = xor_bytes(
    xor_bytes(ciphertext[:-16], ciphertext2[:-16]),
    message
)

print("XOR attack recovered second reading:", attempted_recovery == message2)

# Display the results
print("Original reading:", message)
print("Nonce:", nonce.hex())
print("Encrypted reading:", ciphertext.hex())
print("Second nonce:", nonce2.hex())
print("Second encrypted reading:", ciphertext2.hex())

# Decrypt the encrypted reading
decrypted_message = receive_message(nonce, ciphertext, associated_data)
decrypted_message2 = receive_message(nonce2, ciphertext2, associated_data)
# Display the decrypted reading
print("Decrypted reading:", decrypted_message)
print("Second decrypted reading:", decrypted_message2)

# Test whether AES-GCM detects tampering
from cryptography.exceptions import InvalidTag

tampered_ciphertext = bytearray(ciphertext)
tampered_ciphertext[0] ^= 1

try:
    aesgcm.decrypt(nonce, bytes(tampered_ciphertext), associated_data)
    print("Tampering was not detected!")
except InvalidTag:
    print("Tampering detected: authentication failed.")
    # Test whether AES-GCM rejects incorrect associated data
try:
    aesgcm.decrypt(nonce, ciphertext, b"METER=9999")
    print("Incorrect associated data was accepted!")
except InvalidTag:
    print("Incorrect associated data rejected: authentication failed.")
    # Test replay protection by resending the first message
receive_message(nonce, ciphertext, associated_data)