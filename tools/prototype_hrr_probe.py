"""Prototype: does a TLS server support a given named group?
Send a TLS 1.3 ClientHello offering only the given group(s) with an EMPTY key_share.
A server that supports one must reply with HelloRetryRequest naming it (RFC 8446 4.1.4)."""
import os, socket, struct, sys

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00", 0x001D: "x25519", 0x0017: "secp256r1"}


def ext(t, data):
    return struct.pack(">HH", t, len(data)) + data


def client_hello(host, groups):
    sni = host.encode()
    exts = b"".join([
        ext(0x0000, struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni),
        ext(0x002B, b"\x02\x03\x04"),                                  # supported_versions: TLS1.3
        ext(0x000A, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups)),
        ext(0x0033, b"\x00\x00"),                                      # key_share: empty
        ext(0x000D, struct.pack(">H", 18) + bytes.fromhex("040308040401050308050501080606010807")),
        ext(0x002D, b"\x01\x01"),                                      # psk_key_exchange_modes
    ])
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def probe(host, groups, port=443, timeout=8):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(client_hello(host, groups))
        hdr = b""
        while len(hdr) < 5:
            chunk = s.recv(5 - len(hdr))
            if not chunk:
                return "closed"
            hdr += chunk
        ctype, _, ln = hdr[0], hdr[1:3], struct.unpack(">H", hdr[3:5])[0]
        data = b""
        while len(data) < ln:
            chunk = s.recv(ln - len(data))
            if not chunk:
                break
            data += chunk
    if ctype == 0x15:
        return f"alert {data[1]}"
    if ctype != 0x16 or data[0] != 0x02:
        return f"unexpected type {ctype}"
    p = 4
    ver = data[p:p + 2]; p += 2
    rnd = data[p:p + 32]; p += 32
    sid_len = data[p]; p += 1 + sid_len
    p += 3  # cipher suite + compression
    ext_len = struct.unpack(">H", data[p:p + 2])[0]; p += 2
    end = p + ext_len
    sel = None; neg_ver = ver
    while p < end:
        t, l = struct.unpack(">HH", data[p:p + 4]); p += 4
        if t == 0x0033 and len(data[p:p + l]) >= 2:
            sel = struct.unpack(">H", data[p:p + 2])[0]
        if t == 0x002B:
            neg_ver = data[p:p + 2]
        p += l
    kind = "HRR" if rnd == HRR_RANDOM else "ServerHello"
    return f"{kind} ver={neg_ver.hex()} group={GROUPS.get(sel, hex(sel) if sel else None)}"


if __name__ == "__main__":
    for host in sys.argv[1:]:
        r1 = probe(host, [0x11EC])
        r2 = probe(host, [0x11EC, 0x001D])
        print(f"{host:24} PQ-only: {r1:45} | pref(PQ,x25519): {r2}")
