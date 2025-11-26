#!/usr/bin/env python3
"""
Simple educational Elliptic Curve Cryptosystem (ECIES-like):
 - Uses scalar mult on an elliptic curve (secp256k1 params included)
 - Sender: generates ephemeral k, computes R = k*G, S = k*Ppub (shared point)
 - Derive symmetric key = SHA256(S.x || S.y)
 - Use key-stream (SHA256 iterative) XOR to encrypt/decrypt message bytes

NOT FOR PRODUCTION. Use established libraries for real security.
"""
import hashlib
import secrets
import sys

# ---------------------------
# Elliptic curve arithmetic
# ---------------------------

class Curve:
    def __init__(self, name, p, a, b, Gx, Gy, n):
        self.name = name
        self.p = p  # prime
        self.a = a
        self.b = b
        self.G = Point(Gx, Gy, self)
        self.n = n  # base point order

class Point:
    def __init__(self, x, y, curve):
        self.x = x
        self.y = y
        self.curve = curve

    def is_at_infinity(self):
        return self.x is None and self.y is None

    def __eq__(self, other):
        if self.is_at_infinity() and other.is_at_infinity():
            return True
        return self.x == other.x and self.y == other.y and self.curve == other.curve

    def __repr__(self):
        if self.is_at_infinity():
            return "Point(INF)"
        return f"Point(x={self.x}, y={self.y})"

# point at infinity (singleton-like)
def INF(curve):
    return Point(None, None, curve)

def inv_mod(k, p):
    """Modular inverse (k^-1 mod p)"""
    if k % p == 0:
        raise ZeroDivisionError("no inverse")
    return pow(k, p - 2, p)

def point_add(P, Q):
    """Add two points P and Q on the same curve."""
    curve = P.curve
    if P.is_at_infinity():
        return Q
    if Q.is_at_infinity():
        return P
    p = curve.p

    if P.x == Q.x and (P.y != Q.y or P.y == 0):
        return INF(curve)

    if P.x == Q.x:
        # P == Q -> use tangent slope
        s = (3 * P.x * P.x + curve.a) * inv_mod(2 * P.y, p) % p
    else:
        s = (Q.y - P.y) * inv_mod(Q.x - P.x, p) % p

    rx = (s * s - P.x - Q.x) % p
    ry = (s * (P.x - rx) - P.y) % p
    return Point(rx, ry, curve)

def scalar_mult(k, P):
    """Multiply point P by integer k using double-and-add."""
    if k % P.curve.n == 0 or P.is_at_infinity():
        return INF(P.curve)
    if k < 0:
        # k * P = -k * (-P)
        return scalar_mult(-k, Point(P.x, (-P.y) % P.curve.p, P.curve))

    result = INF(P.curve)
    addend = P

    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result

# ---------------------------
# Curve parameters (secp256k1)
# ---------------------------
# secp256k1: y^2 = x^3 + 0*x + 7 over prime p
secp256k1 = Curve(
    name="secp256k1",
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a = 0,
    b = 7,
    Gx = 55066263022277343669578718895168534326250603453777594175500187360389116729240,
    Gy = 32670510020758816978083085130507043184471273380659243275938904335757337482424,
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
)

CURVES = {"secp256k1": secp256k1}

# ---------------------------
# Key generation, KDF, XOR keystream
# ---------------------------
def generate_keypair(curve=secp256k1):
    """Return (priv_int, pub_point)."""
    priv = secrets.randbelow(curve.n - 1) + 1
    pub = scalar_mult(priv, curve.G)
    return priv, pub

def derive_shared_key(point):
    """Derive symmetric key bytes from shared EC point using SHA256.
       Input: Point (x,y). Output: 32-byte key."""
    if point.is_at_infinity():
        raise ValueError("shared point is at infinity")
    bx = point.x.to_bytes((point.x.bit_length() + 7)//8, 'big')
    by = point.y.to_bytes((point.y.bit_length() + 7)//8, 'big')
    return hashlib.sha256(bx + by).digest()

def keystream_bytes(key, length):
    """Simple KDF-based keystream: SHA256(key || counter) repeated.
       Note: This is educational; use authenticated encryption in real code."""
    out = bytearray()
    counter = 1
    while len(out) < length:
        h = hashlib.sha256()
        h.update(key)
        h.update(counter.to_bytes(4, 'big'))
        out.extend(h.digest())
        counter += 1
    return bytes(out[:length])

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# ---------------------------
# Encryption / Decryption
# ---------------------------
def encrypt_message(plaintext_bytes, recipient_pub_point, curve=secp256k1):
    """ECIES-style encrypt:
       - choose ephemeral k
       - R = k*G
       - S = k * recipient_pub_point
       - symmetric key = KDF(S)
       - ciphertext = XOR(plaintext, keystream)
       return (R_point, ciphertext_bytes)
    """
    k = secrets.randbelow(curve.n - 1) + 1
    R = scalar_mult(k, curve.G)
    S = scalar_mult(k, recipient_pub_point)
    symkey = derive_shared_key(S)
    ks = keystream_bytes(symkey, len(plaintext_bytes))
    ct = xor_bytes(plaintext_bytes, ks)
    return R, ct

def decrypt_message(R_point, ciphertext_bytes, recipient_priv_int, curve=secp256k1):
    """Decrypt counterpart:
       - S' = recipient_priv * R
       - symkey = KDF(S')
       - plaintext = XOR(ct, keystream)
    """
    Sprime = scalar_mult(recipient_priv_int, R_point)
    symkey = derive_shared_key(Sprime)
    ks = keystream_bytes(symkey, len(ciphertext_bytes))
    pt = xor_bytes(ciphertext_bytes, ks)
    return pt

# ---------------------------
# Utilities for CLI
# ---------------------------
def save_point_hex(P):
    if P.is_at_infinity():
        return "INF"
    bx = P.x.to_bytes((P.x.bit_length() + 7)//8, 'big').hex()
    by = P.y.to_bytes((P.y.bit_length() + 7)//8, 'big').hex()
    return f"{bx}:{by}"

def load_point_hex(s, curve):
    if s.strip().upper() == "INF":
        return INF(curve)
    bx, by = s.split(":")
    x = int(bx, 16)
    y = int(by, 16)
    return Point(x, y, curve)

def main():
    print("=== Simple ECC cryptosystem (educational) ===")
    curve = CURVES["secp256k1"]
    print(f"Curve: {curve.name}")
    print("Options:\n 1) Generate keypair\n 2) Encrypt message (given recipient public key)\n 3) Decrypt message (given private key and R)\n 4) Exit")
    while True:
        choice = input("\nChoose (1/2/3/4): ").strip()
        if choice == "1":
            priv, pub = generate_keypair(curve)
            print("\n=== Generated keypair ===")
            print("Private key (hex):", hex(priv))
            print("Public key (point hex):", save_point_hex(pub))
            print("Keep private secret. Share public with senders.")
        elif choice == "2":
            pubhex = input("Enter recipient public key (hex x:y) or paste public from option 1: ").strip()
            try:
                recipient_pub = load_point_hex(pubhex, curve)
            except Exception as e:
                print("Failed to parse public key:", e)
                continue
            message = input("Enter plaintext message (will be UTF-8 encoded): ")
            pt_bytes = message.encode('utf-8')
            R, ct = encrypt_message(pt_bytes, recipient_pub, curve)
            print("\n=== Ciphertext ===")
            print("Ephemeral R (point hex):", save_point_hex(R))
            print("Ciphertext (hex):", ct.hex())
            print("Send BOTH R and ciphertext to recipient.")
        elif choice == "3":
            privhex = input("Enter your private key (hex): ").strip()
            Rhex = input("Enter ephemeral R (point hex) sent by sender: ").strip()
            cthex = input("Enter ciphertext (hex): ").strip()
            try:
                priv = int(privhex, 16)
                R = load_point_hex(Rhex, curve)
                ct = bytes.fromhex(cthex)
            except Exception as e:
                print("Error parsing inputs:", e)
                continue
            try:
                pt = decrypt_message(R, ct, priv, curve)
                print("\nDecrypted plaintext (utf-8 attempted):")
                try:
                    print(pt.decode('utf-8'))
                except:
                    print("Raw bytes:", pt.hex())
            except Exception as e:
                print("Decryption error:", e)
        elif choice == "4":
            print("Bye.")
            break
        else:
            print("Invalid choice. Pick 1,2,3 or 4.")

if __name__ == "__main__":
    main()
