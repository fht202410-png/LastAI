
import argparse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_ctr_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    # In cryptography, CTR takes a 16-byte "initial counter block" (often called IV).
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--p1", default="Attack at dawn!!", help="Plaintext 1 (must match length of p2)")
    ap.add_argument("--p2", default="Attack at dusk!!", help="Plaintext 2 (must match length of p1)")
    ap.add_argument(
        "--key-hex",
        default="00112233445566778899aabbccddeeff",
        help="AES key in hex (16/24/32 bytes)",
    )
    ap.add_argument(
        "--iv-hex",
        default="000102030405060708090a0b0c0d0e0f",
        help="CTR IV/initial counter block in hex (MUST be 16 bytes for AES)",
    )
    args = ap.parse_args()

    p1 = args.p1.encode("utf-8")
    p2 = args.p2.encode("utf-8")
    if len(p1) != len(p2):
        raise ValueError(f"p1 and p2 must have the same length. Got {len(p1)} and {len(p2)}.")

    key = bytes.fromhex(args.key_hex)
    iv = bytes.fromhex(args.iv_hex)
    if len(iv) != 16:
        raise ValueError("CTR IV must be 16 bytes (32 hex chars) for AES in this library.")

    c1 = aes_ctr_encrypt(key, iv, p1)
    c2 = aes_ctr_encrypt(key, iv, p2)

    x = xor_bytes(c1, c2)
    expected = xor_bytes(p1, p2)

    print("CTR nonce/IV reuse demo")
    print(f"Key (hex): {key.hex()}")
    print(f"IV  (hex): {iv.hex()}  (reused intentionally)")
    print(f"P1: {args.p1}")
    print(f"P2: {args.p2}")
    print(f"C1 (hex): {c1.hex()}")
    print(f"C2 (hex): {c2.hex()}")
    print(f"C1 XOR C2 (hex): {x.hex()}")
    print(f"P1 XOR P2 (hex): {expected.hex()}")
    print(f"Check: (C1 XOR C2) == (P1 XOR P2) -> {x == expected}")


if __name__ == "__main__":
    main()