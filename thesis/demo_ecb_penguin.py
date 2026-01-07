
import argparse
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


BMP_HEADER_LEN = 54  # standard BMP header size


def parse_hex_key(hex_str: str) -> bytes:
    b = bytes.fromhex(hex_str)
    if len(b) not in (16, 24, 32):
        raise ValueError("Key must be 16/24/32 bytes (AES-128/192/256) in hex.")
    return b


def aes_ecb_encrypt_blocks(key: bytes, data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()

    full_len = (len(data) // 16) * 16
    head = data[:full_len]
    tail = data[full_len:]  # unchanged to keep same length

    out = bytearray()
    for i in range(0, len(head), 16):
        out += encryptor.update(head[i:i + 16])
    out += encryptor.finalize()
    out += tail
    return bytes(out)


def count_repeated_blocks(data: bytes) -> Tuple[int, int]:
    """Returns (unique_blocks, repeated_blocks) for 16-byte blocks only."""
    full_len = (len(data) // 16) * 16
    blocks = [data[i:i + 16] for i in range(0, full_len, 16)]
    seen = {}
    for blk in blocks:
        seen[blk] = seen.get(blk, 0) + 1
    repeated = sum(1 for v in seen.values() if v > 1)
    return (len(seen), repeated)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True, help="Input BMP file (e.g., tux.bmp)")
    ap.add_argument("--out", dest="out", required=True, help="Output BMP file")
    ap.add_argument(
        "--key-hex",
        dest="key_hex",
        default="00112233445566778899aabbccddeeff",
        help="AES key in hex (default is a fixed demo key; 16/24/32 bytes).",
    )
    args = ap.parse_args()

    in_path = Path(args.inp)
    out_path = Path(args.out)

    raw = in_path.read_bytes()
    if len(raw) < BMP_HEADER_LEN:
        raise ValueError("File too small to be a BMP or has an unexpected format.")

    header = raw[:BMP_HEADER_LEN]
    body = raw[BMP_HEADER_LEN:]

    key = parse_hex_key(args.key_hex)
    encrypted_body = aes_ecb_encrypt_blocks(key, body)

    out_path.write_bytes(header + encrypted_body)

    uniq, rep = count_repeated_blocks(encrypted_body)
    print("ECB demo complete.")
    print(f"Input : {in_path}")
    print(f"Output: {out_path}")
    print(f"Key (hex): {key.hex()}")
    print(f"Ciphertext unique blocks: {uniq}, repeated blocks: {rep} (16-byte blocks)")


if __name__ == "__main__":
    main()