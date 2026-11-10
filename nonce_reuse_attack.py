# First smart meter reading known to the attacker
known_plaintext = b"METER=1234;KWH=0042"
# First encrypted reading intercepted by the attacker
captured_ciphertext1 = bytes.fromhex(
    "fdd9feef32b82ee927d7eb3f000753d29014c2b574b9a0d716dc050104ec334cfcef5c"
)
# Second encrypted reading intercepted by the attacker
captured_ciphertext2 = bytes.fromhex(
    "fdd9feef32b82ee927d7eb3f000753d29019c977486cee9818e85b9d1df74559b882a1"
)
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