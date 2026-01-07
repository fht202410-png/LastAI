
import argparse
import itertools
import string
import time
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass
class DemoCiphertext:
    nonce: bytes
    ciphertext_and_tag: bytes  # AESGCM returns ciphertext||tag


def derive_key_sha256(password: str) -> bytes:
    # Fast (insecure) key derivation: NOT recommended in real systems.
    return hashlib.sha256(password.encode("utf-8")).digest()  # 32 bytes -> AES-256


def encrypt_with_password(password: str, plaintext: bytes, aad: bytes = b"") -> DemoCiphertext:
    key = derive_key_sha256(password)
    aesgcm = AESGCM(key)
    nonce = b"\x00" * 12  # fixed nonce for reproducibility of the demo (NOT a best practice)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return DemoCiphertext(nonce=nonce, ciphertext_and_tag=ct)


def try_decrypt(password: str, demo: DemoCiphertext, aad: bytes = b"") -> bytes | None:
    key = derive_key_sha256(password)
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(demo.nonce, demo.ciphertext_and_tag, aad)
    except Exception:
        return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--length", type=int, default=4, help="Password length (default 4 for speed)")
    ap.add_argument("--charset", default="lowercase", choices=["lowercase", "digits", "lowercase+digits"])
    ap.add_argument("--target-password", default="test", help="Password used to generate the ciphertext (must match length)")
    ap.add_argument("--max-tries", type=int, default=0, help="Stop after this many guesses (0 = no limit)")
    args = ap.parse_args()

    if args.charset == "lowercase":
        alphabet = string.ascii_lowercase
    elif args.charset == "digits":
        alphabet = string.digits
    else:
        alphabet = string.ascii_lowercase + string.digits

    if len(args.target_password) != args.length:
        raise ValueError("target-password length must match --length for this demo.")

    # Known-format plaintext (prefix check acts like “known plaintext / known structure”)
    plaintext = b"MSG: demo payload for brute-force test"
    aad = b"demo-aad"

    demo = encrypt_with_password(args.target_password, plaintext, aad=aad)

    print("Brute-force demo (offline guessing)")
    print(f"Alphabet size: {len(alphabet)}")
    print(f"Length: {args.length}")
    print(f"Search space: {len(alphabet) ** args.length:,} candidates")
    print(f"Nonce (hex): {demo.nonce.hex()}")
    print(f"Ciphertext||tag (hex): {demo.ciphertext_and_tag.hex()[:64]}... (truncated)")
    print("Starting brute force...")

    start = time.perf_counter()
    tries = 0

    for tup in itertools.product(alphabet, repeat=args.length):
        pwd = "".join(tup)
        tries += 1

        pt = try_decrypt(pwd, demo, aad=aad)
        if pt is not None and pt.startswith(b"MSG:"):
            elapsed = time.perf_counter() - start
            rate = tries / elapsed if elapsed > 0 else float("inf")
            print("\nFOUND!")
            print(f"Password: {pwd}")
            print(f"Recovered plaintext: {pt!r}")
            print(f"Tries: {tries:,}")
            print(f"Time: {elapsed:.4f} s")
            print(f"Rate: {rate:,.0f} guesses/s")
            return

        if args.max_tries and tries >= args.max_tries:
            break

    elapsed = time.perf_counter() - start
    rate = tries / elapsed if elapsed > 0 else 0.0
    print("\nNot found within limit.")
    print(f"Tries: {tries:,}")
    print(f"Time: {elapsed:.4f} s")
    print(f"Rate: {rate:,.0f} guesses/s")


if __name__ == "__main__":
    main()