# First smart meter reading known to the attacker
known_plaintext = b"METER=1234;KWH=0042"
# Read ciphertexts saved by flawed_encryption.py
with open("captured_ciphertexts.txt", "r") as file:
    lines = file.read().splitlines()

captured_ciphertext1 = bytes.fromhex(lines[0])
captured_ciphertext2 = bytes.fromhex(lines[1])

# Remove the 16-byte authentication tags
encrypted_data1 = captured_ciphertext1[:-16]
encrypted_data2 = captured_ciphertext2[:-16]
# XOR two sequences of bytes
def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))
# Recover the second plaintext without the AES key
recovered_plaintext = xor_bytes(
    xor_bytes(encrypted_data1, encrypted_data2),
    known_plaintext
)
# Display the recovered smart meter reading
print("Recovered reading:", recovered_plaintext)
