#!/usr/bin/env python3
"""Independent decoder of a QUIC v1 Initial datagram.

Re-derives the initial keys from the DCID, removes header protection,
decrypts the payload and walks the TLS ClientHello, printing the
structure: extension order, offsets and sizes.  Used to verify the
parsing logic of the quic_preread module against ground truth.

Usage: quic_decode.py <datagram_file>
"""

import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def read_varint(data, pos):
    first = data[pos]
    length = 1 << (first >> 6)
    value = first & 0x3F
    for i in range(1, length):
        value = (value << 8) | data[pos + i]
    return value, pos + length


def hkdf_expand_label(secret, label, length):
    info = length.to_bytes(2, "big") + bytes([len(label)]) + label + b"\x00"
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)


def main():
    with open(sys.argv[1], "rb") as f:
        data = f.read()

    print(f"datagram: {len(data)} bytes")
    print(f"flags: {data[0]:#04x}")
    version = int.from_bytes(data[1:5], "big")
    print(f"version: {version:#010x}")

    pos = 5
    dcid_len = data[pos]
    pos += 1
    dcid = data[pos:pos + dcid_len]
    pos += dcid_len
    scid_len = data[pos]
    pos += 1
    scid = data[pos:pos + scid_len]
    pos += scid_len
    print(f"dcid ({dcid_len}): {dcid.hex()}")
    print(f"scid ({scid_len}): {scid.hex()}")

    packet_type = (data[0] & 0x30) >> 4
    print(f"packet type: {packet_type} (0=initial)")
    assert packet_type == 0, "not an initial packet"

    token_len, pos = read_varint(data, pos)
    pos += token_len
    print(f"token len: {token_len}")

    length, pos = read_varint(data, pos)
    print(f"packet len: {length}")

    pkt_end = pos + length
    pn_start = pos

    # initial keys from DCID: PRK = HKDF-Extract(salt, dcid) = HMAC(salt, dcid)
    hmac = HMAC(V1_SALT, hashes.SHA256())
    hmac.update(dcid)
    is_secret = hmac.finalize()
    client_secret = hkdf_expand_label(is_secret, b"tls13 client in", 32)
    key = hkdf_expand_label(client_secret, b"tls13 quic key", 16)
    iv = hkdf_expand_label(client_secret, b"tls13 quic iv", 12)
    hp = hkdf_expand_label(client_secret, b"tls13 quic hp", 16)
    print(f"key: {key.hex()}")

    # header protection
    sample = data[pn_start + 4:pn_start + 20]
    cipher = Cipher(algorithms.AES(hp), modes.ECB())
    enc = cipher.encryptor()
    mask = enc.update(sample) + enc.finalize()

    flags = data[0] ^ (mask[0] & 0x0F)
    pn_len = (flags & 0x03) + 1
    pn_bytes = bytes(data[pn_start + i] ^ mask[i + 1] for i in range(pn_len))
    pn = int.from_bytes(pn_bytes, "big")
    print(f"cleared flags: {flags:#04x}, pn: {pn} (len {pn_len})")

    # nonce
    nonce = bytearray(iv)
    pn_be = pn.to_bytes(8, "big")
    for i in range(8):
        nonce[4 + i] ^= pn_be[i]

    # AAD
    ad = bytearray(data[:pn_start + pn_len])
    ad[0] = flags
    ad[pn_start:pn_start + pn_len] = pn_bytes
    print(f"ad: {len(ad)} bytes, aad={bytes(ad).hex()[:60]}...")

    ciphertext = data[pn_start + pn_len:pkt_end]
    print(f"ciphertext: {len(ciphertext)} bytes (includes the AEAD tag)")

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    plain = AESGCM(key).decrypt(bytes(nonce), ciphertext, bytes(ad))
    print(f"decrypted: {len(plain)} bytes")

    # frames
    fpos = 0
    while fpos < len(plain):
        ftype = plain[fpos]
        if ftype == 0x00 or ftype == 0x01:
            fpos += 1
            continue
        ftype, fpos2 = read_varint(plain, fpos)
        if ftype != 0x06:
            print(f"frame type {ftype:#x} at {fpos}, stopping")
            break
        offset, fpos2 = read_varint(plain, fpos2)
        flen, fpos2 = read_varint(plain, fpos2)
        print(f"CRYPTO frame: offset={offset} len={flen} at {fpos}")
        crypto = plain[fpos2:fpos2 + flen]
        fpos = fpos2 + flen

        # TLS ClientHello walk
        assert crypto[0] == 1, f"not a client hello: {crypto[0]}"
        ch_len = int.from_bytes(crypto[1:4], "big")
        print(f"ClientHello: declared {ch_len}, have {len(crypto) - 4}")

        cpos = 4
        cpos += 2  # legacy version
        cpos += 32  # random
        sid_len = crypto[cpos]
        cpos += 1 + sid_len
        print(f"session id len: {sid_len}")
        cs_len = int.from_bytes(crypto[cpos:cpos + 2], "big")
        cpos += 2 + cs_len
        print(f"cipher suites len: {cs_len}")
        cm_len = crypto[cpos]
        cpos += 1 + cm_len
        print(f"compression methods len: {cm_len}")
        ext_total = int.from_bytes(crypto[cpos:cpos + 2], "big")
        cpos += 2
        print(f"extensions total: {ext_total}, at offset {cpos}")

        end = min(cpos + ext_total, len(crypto))
        while cpos + 4 <= end:
            etype = int.from_bytes(crypto[cpos:cpos + 2], "big")
            elen = int.from_bytes(crypto[cpos + 2:cpos + 4], "big")
            have = min(elen, len(crypto) - cpos - 4)
            print(
                f"  ext type={etype:#06x} len={elen}"
                f" (have {have})"
                f" at {cpos}"
                + ("  [TRUNCATED]" if have < elen else "")
            )
            if etype in (0x0000, 0x0010) and have >= elen:
                print(f"    data: {crypto[cpos + 4:cpos + 4 + elen].hex()}")
            cpos += 4 + elen

        break


if __name__ == "__main__":
    main()
