# Smart Meter Security — CA2 Maher Khamessi

This project tests AES-128-GCM encryption using simulated smart-meter readings.

It includes a correct implementation with encryption, authentication and replay protection, a deliberately flawed version that reuses a nonce, and an attack script that demonstrates how nonce reuse can expose a reading.

## Installation

1. Install Python 3.
2. Open the CA2_Smart_Meter_Security folder in VS Code.
3. Open the terminal and run:

   python -m pip install -r requirements.txt

## Running the Project

Run these commands one at a time in the VS Code terminal:

python encryption_test.py
python flawed_encryption.py
python nonce_reuse_attack.py

- **`encryption_test.py`:** Tests encryption, decryption, tampering detection, incorrect associated data and replay protection.
- **`flawed_encryption.py`:** Encrypts two readings using the same AES key and nonce.
- **`nonce_reuse_attack.py`:** Uses previously captured ciphertexts to recover the second reading without the AES key.

## Expected Results

- **Correct implementation:** Both readings are decrypted successfully. Tampering, incorrect associated data and replayed messages are rejected. XOR attack returns `False`.
- **Flawed implementation:** Two encrypted readings are produced using the same nonce.
- **Nonce-reuse attack:** The second reading is recovered:

Recovered reading: b'METER=1234;KWH=0099'

**Note:** Run flawed_encryption.py before nonce_reuse_attack.py. The flawed implementation saves fresh ciphertexts to captured_ciphertexts.txt, and the attack script reads them to recover the second reading.
