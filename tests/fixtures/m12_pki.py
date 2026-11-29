#!/usr/bin/env python3
"""Generate private M12 web-panel PKI fixtures in a temporary directory.

The generated material is test-only. It never leaves the supplied private
directory and is never committed.
"""

import argparse
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    parser.add_argument("--ip", action="append", default=[])
    parser.add_argument("--dns", action="append", default=[])
    parser.add_argument("--expired", action="store_true")
    parser.add_argument("--not-yet-valid", action="store_true")
    parser.add_argument("--ca-common-name", default="Angara M12 test CA")
    parser.add_argument("--leaf-common-name", default="Angara M12 test panel")
    args = parser.parse_args()

    directory = Path(args.dir)
    directory.mkdir(parents=True, exist_ok=True)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = name(args.ca_common_name)
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - datetime.timedelta(days=30))
        .not_valid_after(now() + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    not_before = now() - datetime.timedelta(days=1)
    not_after = now() + datetime.timedelta(days=30)
    if args.expired:
        not_before = now() - datetime.timedelta(days=10)
        not_after = now() - datetime.timedelta(days=1)
    if args.not_yet_valid:
        not_before = now() + datetime.timedelta(days=1)
        not_after = now() + datetime.timedelta(days=30)

    san = [x509.DNSName(value) for value in args.dns]
    san += [x509.IPAddress(ipaddress.ip_address(value)) for value in args.ip]
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(args.leaf_common_name))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san), critical=False
        )
    builder = builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    builder = builder.add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
    )
    leaf = builder.sign(ca_key, hashes.SHA256())

    (directory / "ca.pem").write_bytes(
        ca.public_bytes(serialization.Encoding.PEM)
    )
    (directory / "chain.pem").write_bytes(
        leaf.public_bytes(serialization.Encoding.PEM)
    )
    (directory / "key.pem").write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (directory / "ca.pem").chmod(0o640)
    (directory / "chain.pem").chmod(0o640)
    (directory / "key.pem").chmod(0o640)


if __name__ == "__main__":
    main()
