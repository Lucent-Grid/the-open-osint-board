"""Asks a Windows machine for its exact build over SMB2.

When a client starts to log in, Windows replies with a challenge that states
its build number and name. We stop there: no user name or password is sent and
no login is attempted."""

import os
import re
import socket
import struct

_NTLM_NEGOTIATE = b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + bytes(16) + bytes((10, 0, 0x61, 0x4A, 0, 0, 0, 15))


def _der(tag, body):
    n = len(body)
    return bytes((tag,)) + (bytes((n,)) if n < 128 else b"\x81" + bytes((n,))) + body


def _packet(command, msg_id, body):
    head = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, command, 31, 0, 0, msg_id, 0, 0, 0, bytes(16))
    return struct.pack("!I", len(head) + len(body)) + head + body


def _recv(sock):
    def exact(n):
        out = b""
        while len(out) < n:
            part = sock.recv(n - len(out))
            if not part:
                raise OSError("connection closed")
            out += part
        return out
    n = struct.unpack("!I", exact(4))[0]
    if n > 65536:
        raise OSError("unexpected reply")
    return exact(n)


def parse_challenge(data):
    """→ {'build': '10.0.19045', 'name': 'PC-1'} from a reply holding an NTLM challenge."""
    i = data.find(b"NTLMSSP\0\x02\0\0\0")
    if i < 0 or len(data) < i + 56:
        return None
    m = data[i:]
    flags = struct.unpack("<I", m[20:24])[0]
    build = ""
    if flags & 0x02000000:
        major, minor, num = struct.unpack("<BBH", m[48:52])
        if num:                                     # Samba reports build 0
            build = f"{major}.{minor}.{num}"
    name = ""
    ln, _, off = struct.unpack("<HHI", m[40:48])
    info = m[off:off + ln]
    while len(info) >= 4:
        t, n = struct.unpack("<HH", info[:4])
        if t == 0:
            break
        if t == 1:                                  # NetBIOS computer name
            name = re.sub(r"[^\w.-]", "", info[4:4 + n].decode("utf-16-le", "replace"))[:63]
        info = info[4 + n:]
    return {"build": build, "name": name}


def query(ip, port=445, timeout=5):
    try:
        with socket.create_connection((ip, port), timeout) as s:
            s.settimeout(timeout)
            dialects = (0x0202, 0x0210, 0x0300, 0x0302)
            s.sendall(_packet(0, 0, struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0, os.urandom(16), 0)
                              + struct.pack(f"<{len(dialects)}H", *dialects)))
            if _recv(s)[:4] != b"\xfeSMB":
                return None
            oid_spnego = bytes.fromhex("06062b0601050502")
            oid_ntlm = bytes.fromhex("060a2b06010401823702020a")
            token = _der(0x60, oid_spnego + _der(0xA0, _der(0x30, _der(0xA0, _der(0x30, oid_ntlm))
                                                            + _der(0xA2, _der(0x04, _NTLM_NEGOTIATE)))))
            s.sendall(_packet(1, 1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0) + token))
            return parse_challenge(_recv(s))
    except (OSError, struct.error, ValueError):
        return None
