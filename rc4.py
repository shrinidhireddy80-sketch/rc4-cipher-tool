import base64

def ksa(key_bytes: bytes) -> list[int]:
    """Key-Scheduling Algorithm (KSA): Initializes the 256-byte permutation S."""
    S = list(range(256))
    j = 0
    key_len = len(key_bytes)
    for i in range(256):
        j = (j + S[i] + key_bytes[i % key_len]) % 256
        S[i], S[j] = S[j], S[i]
    return S

def prga(S: list[int], data_len: int):
    """Pseudo-Random Generation Algorithm (PRGA): Yields keystream bytes."""
    i = 0
    j = 0
    for _ in range(data_len):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        K = S[(S[i] + S[j]) % 256]
        yield K

def rc4_crypt(data: bytes, key: bytes) -> bytes:
    """Applies RC4 XOR transformation to data using the given key."""
    if not key:
        raise ValueError("Secret key cannot be empty.")
    S = ksa(key)
    keystream = prga(S, len(data))
    return bytes([b ^ k for b, k in zip(data, keystream)])

def encrypt_text(plaintext: str, key: str, out_format: str = "hex") -> str:
    """Encrypts UTF-8 plaintext into Hex or Base64 ciphertext."""
    cipher_bytes = rc4_crypt(plaintext.encode("utf-8"), key.encode("utf-8"))
    if out_format == "base64":
        return base64.b64encode(cipher_bytes).decode("ascii")
    return cipher_bytes.hex()

def decrypt_text(ciphertext: str, key: str, in_format: str = "hex") -> str:
    """Decrypts Hex or Base64 ciphertext back into UTF-8 plaintext."""
    cleaned = ciphertext.strip()
    if in_format == "base64":
        cipher_bytes = base64.b64decode(cleaned)
    else:
        cipher_bytes = bytes.fromhex(cleaned.replace(" ", ""))
    plain_bytes = rc4_crypt(cipher_bytes, key.encode("utf-8"))
    return plain_bytes.decode("utf-8")