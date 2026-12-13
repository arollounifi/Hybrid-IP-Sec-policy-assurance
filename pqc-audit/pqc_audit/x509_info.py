"""Minimal X.509 reader for the authentication context (standard library only).

VICI list-certs returns certificates as DER blobs. This module extracts the
fields pqc-audit reports: subject, subjectAltName, public key algorithm and
size, and signature algorithm. It does not validate anything: the daemon has
already validated the certificates it holds.
"""

import socket  # already loaded by the vici module; ipaddress costs more to import

KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "ECDSA",
    "1.3.101.112": "ED25519",
    "1.3.101.113": "ED448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ED25519",
    "1.3.101.113": "ED448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

POST_QUANTUM_KEYS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

CURVE_BITS = {
    "1.2.840.10045.3.1.7": 256,  # prime256v1 / P-256
    "1.3.132.0.34": 384,         # secp384r1 / P-384
    "1.3.132.0.35": 521,         # secp521r1 / P-521
}

FIXED_KEY_BITS = {"ED25519": 256, "ED448": 448}

# Same short names strongSwan prints for distinguished names (%Y).
DN_ATTRIBUTES = {
    "2.5.4.3": "CN",
    "2.5.4.5": "SN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "E",
}

SUBJECT_ALT_NAME = "2.5.29.17"


def _read_tlv(data, pos):
    tag = data[pos]
    length = data[pos + 1]
    pos += 2

    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count

    end = pos + length
    if end > len(data):
        raise ValueError("truncated DER element")

    return tag, data[pos:end], end


def _children(data):
    items = []
    pos = 0

    while pos < len(data):
        tag, value, pos = _read_tlv(data, pos)
        items.append((tag, value))

    return items


def _oid(value):
    first = value[0]
    parts = [first // 40, first % 40] if first < 80 else [2, first - 80]
    number = 0

    for byte in value[1:]:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(number)
            number = 0

    return ".".join(str(part) for part in parts)


def _text(tag, value):
    if tag == 0x1E:  # BMPString
        return value.decode("utf-16-be", errors="replace")
    return value.decode("utf-8", errors="replace")


def _name(value):
    parts = []

    for _, rdn in _children(value):
        for _, attribute in _children(rdn):
            (_, oid), (tag, text) = _children(attribute)[:2]
            oid = _oid(oid)
            parts.append(f"{DN_ATTRIBUTES.get(oid, oid)}={_text(tag, text)}")

    return ", ".join(parts)


def _subject_alt_names(extensions):
    names = []

    for _, extension in _children(_children(extensions)[0][1]):
        fields = _children(extension)
        if _oid(fields[0][1]) != SUBJECT_ALT_NAME:
            continue

        general_names = _children(fields[-1][1])[0][1]
        for tag, value in _children(general_names):
            if tag in (0x81, 0x82, 0x86):  # rfc822Name, dNSName, URI
                names.append(value.decode("ascii", errors="replace"))
            elif tag == 0x87 and len(value) in (4, 16):  # iPAddress
                family = socket.AF_INET if len(value) == 4 else socket.AF_INET6
                names.append(socket.inet_ntop(family, value))

    return names


def _key_bits(key_type, algorithm, public_key):
    if key_type in ("RSA", "RSA-PSS"):
        # BIT STRING: one "unused bits" byte, then RSAPublicKey ::= SEQUENCE { n, e }
        _, rsa_key, _ = _read_tlv(public_key[1:], 0)
        modulus = _children(rsa_key)[0][1]
        return int.from_bytes(modulus, "big").bit_length()

    if key_type == "ECDSA" and len(algorithm) > 1 and algorithm[1][0] == 0x06:
        return CURVE_BITS.get(_oid(algorithm[1][1]))

    return FIXED_KEY_BITS.get(key_type)


def parse_certificate(der):
    """Return the reported fields of a DER-encoded X.509 certificate.

    Raises ValueError (or IndexError) if the data is not a certificate.
    """

    _, certificate, _ = _read_tlv(der, 0)
    tbs, signature_algorithm = _children(certificate)[:2]
    fields = _children(tbs[1])

    if fields[0][0] == 0xA0:  # explicit version
        fields = fields[1:]

    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    issuer = _name(fields[2][1])
    subject = _name(fields[4][1])

    spki = _children(fields[5][1])
    algorithm = _children(spki[0][1])
    key_oid = _oid(algorithm[0][1])
    key_type = KEY_ALGORITHMS.get(key_oid, key_oid)

    alt_names = []
    for tag, value in fields[6:]:
        if tag == 0xA3:  # [3] extensions
            alt_names = _subject_alt_names(value)

    signature_oid = _oid(_children(signature_algorithm[1])[0][1])

    return {
        "subject": subject,
        "issuer": issuer,
        "subject_alt_names": alt_names,
        "public_key": key_type,
        "key_bits": _key_bits(key_type, algorithm, spki[1][1]),
        "signature_algorithm": SIGNATURE_ALGORITHMS.get(signature_oid, signature_oid),
        "post_quantum": key_type in POST_QUANTUM_KEYS,
    }
