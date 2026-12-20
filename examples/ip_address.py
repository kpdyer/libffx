"""Encrypt entire IP addresses as integers, preserving the address family.

An IPv6 scope ID, such as %eth0, stays in clear text.

Run with: python -m examples.ip_address
"""

import ipaddress
import secrets

from ffx import FF1


def _transform(ip: str, cipher: FF1, *, decrypt: bool) -> str:
    addr = ipaddress.ip_address(ip)
    operation = cipher.decrypt_int if decrypt else cipher.encrypt_int
    value = operation(int(addr), domain=1 << addr.max_prefixlen, tweak=b"ip")
    # Small integers can also be IPv6 addresses. Keep the original family.
    result = str(type(addr)(value))
    if isinstance(addr, ipaddress.IPv6Address) and addr.scope_id is not None:
        return f"{result}%{addr.scope_id}"
    return result


def encrypt_ip(ip: str, cipher: FF1) -> str:
    """Encrypt an IPv4 or IPv6 address to another valid address."""
    return _transform(ip, cipher, decrypt=False)


def decrypt_ip(ip: str, cipher: FF1) -> str:
    """Decrypt an address produced by encrypt_ip."""
    return _transform(ip, cipher, decrypt=True)


def main():
    cipher = FF1(secrets.token_bytes(16))

    ips = [
        "192.168.1.1",
        "10.0.0.42",
        "8.8.8.8",
        "2001:db8::8a2e:370:7334",
        "fe80::1",
        "::",
        "::1",
    ]

    print("IP Address Format-Preserving Encryption")
    print("=" * 50)

    for ip in ips:
        encrypted = encrypt_ip(ip, cipher)
        decrypted = decrypt_ip(encrypted, cipher)
        assert decrypted == str(ipaddress.ip_address(ip))

        print(f"\nOriginal:  {ip}")
        print(f"Encrypted: {encrypted}")
        print(f"Decrypted: {decrypted}")


if __name__ == "__main__":
    main()
