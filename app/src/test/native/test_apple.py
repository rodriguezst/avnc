#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Local RFB interoperability tests: python3 test_apple.py /path/to/client.

Requires cryptography. Each case passes one socketpair FD to the host harness;
no listener, external credentials, or live server is used. Server crypto uses independent Python
implementations and cryptography primitives, never client-produced expected data.
"""
import datetime
import hashlib
import hmac
import os
import socket
import ssl
import struct
import tempfile
import subprocess
import sys
import unittest
import zlib
from contextlib import contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CLIENT = None
USER = 'local-test-user'
PASSWORD = 'local-test-password'
N = int('''AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050
A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50
E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8
55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B
CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748
544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6
AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6
94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73'''.replace('\n', ''), 16)


# RFC 5054 4096-bit group, g = 5.
N4096 = int('''FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437
4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05
98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB
9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718
3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33
A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7
ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864
D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2
08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7
88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8
DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2
233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9
93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF'''.replace('\n', ''), 16)


def u16(n):
    return struct.pack('!H', n)


def u32(n):
    return struct.pack('!I', n)


def integer(n, size=256):
    return n.to_bytes(size, 'big')


def field(data):
    return u16(len(data)) + data


def opaque(data):
    return bytes([len(data)]) + data


def wrapped(data):
    return u32(len(data)) + data


def sha(data):
    return hashlib.sha512(data).digest()


def decrypt(key, data):
    ctx = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return ctx.update(data) + ctx.finalize()


def receive(sock, size):
    data = b''
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise AssertionError('unexpected EOF reading %d bytes (%d received)' % (size, len(data)))
        data += part
    return data


def message(sock):
    size = struct.unpack('!I', receive(sock, 4))[0]
    if size > 65536:
        raise AssertionError('unbounded client message: %d' % size)
    return receive(sock, size)


class Fields:
    def __init__(self, data):
        self.data = data

    def take(self, n):
        if len(self.data) < n:
            raise AssertionError('truncated field')
        result, self.data = self.data[:n], self.data[n:]
        return result

    def field(self, width=2):
        return self.take(int.from_bytes(self.take(width), 'big'))

    def done(self):
        if self.data:
            raise AssertionError('trailing field data')


def inner(data):
    reader = Fields(data)
    result = reader.field(4)
    reader.done()
    return Fields(result)


def rectangle(encoding, body, size=0):
    return struct.pack('!BBHHHHHi', 0, 0, 1, 0, 0, size, size, encoding) + body


def encrypt(key, data):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(data)


class Records:
    """Independent server stream. With an IV, use stateful ComCryption."""
    def __init__(self, key, iv=None):
        self.key = key
        self.iv = iv
        self.tx_id = self.rx_id = 0
        if iv:
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
            self.tx, self.rx = cipher.encryptor(), cipher.decryptor()

    def announcement(self, login):
        return rectangle(1103, u32(1) + encrypt(login, self.key + self.iv))

    def wrap(self, data, bad_padding=False):
        if self.iv:
            plain = field(data) + bytes((-len(data) - 22) % 16)
            checksum = hashlib.sha1(u32(self.tx_id) + plain).digest()
            self.tx_id += 1
            return field(self.tx.update(plain + checksum))
        iv = os.urandom(16)
        n = 16 - len(data) % 16
        plain = data + bytes([0 if bad_padding else n]) * n
        ctx = Cipher(algorithms.AES(self.key), modes.CBC(iv)).encryptor()
        return field(encrypt(self.key, iv) + ctx.update(plain))

    def read(self, sock):
        data = receive(sock, int.from_bytes(receive(sock, 2), 'big'))
        if self.iv:
            plain = self.rx.update(data)
            expected = hashlib.sha1(u32(self.rx_id) + plain[:-20]).digest()
            self.rx_id += 1
            if plain[-20:] != expected:
                raise AssertionError('bad ComCryption checksum')
            return Fields(plain[:-20]).field()
        iv = decrypt(self.key, data[:16])
        plain = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor().update(data[16:])
        n = plain[-1]
        if not 1 <= n <= 16 or plain[-n:] != bytes([n]) * n:
            raise AssertionError('bad CBC padding')
        return plain[:-n]


class AppleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    @contextmanager
    def client(self, security=0, success=True, protection=None, username=USER, messages=0, clipboard=False, env=None):
        server, child = socket.socketpair()
        server.settimeout(5)
        args = [CLIENT, str(child.fileno()), str(security), username, PASSWORD, str(messages)]
        if clipboard:
            args.append('clipboard')
        proc = subprocess.Popen(args, pass_fds=(child.fileno(),), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env={**os.environ, **(env or {})})
        child.close()
        try:
            yield server
            # Keep the peer open: rejection must be prompt, not caused by EOF.
            out, err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0 if success else 1,
                             'stdout=%r stderr=%s' % (out, err.decode(errors='replace')))
            if protection == 5:
                self.assertIn(b'Apple: native session encryption confirmed in both directions', err)
            if protection in (4, 5) and security != -1:
                self.assertIn(b'Apple: encrypted session record sent', err)
                self.assertIn(b'Apple: encrypted session record received', err)
            elif protection in (2, 3) or security == -1:
                self.assertNotIn(b'Apple: encrypted session record', err)
            if protection is not None:
                self.assertIn(str(protection), out.decode().splitlines(), out)
        finally:
            server.close()
            if proc.poll() is None:
                proc.kill()
            _, diagnostics = proc.communicate()
            for error in (b'runtime error:', b'ERROR: AddressSanitizer', b'ERROR: LeakSanitizer'):
                self.assertNotIn(error, diagnostics, diagnostics.decode(errors='replace'))

    def negotiate(self, sock, offered, selected, apple=True, reply_apple=True):
        sock.sendall(b'RFB 003.889\n' if apple else b'RFB 003.008\n')
        self.assertEqual(receive(sock, 12), b'RFB 003.889\n' if reply_apple else b'RFB 003.008\n')
        sock.sendall(bytes([len(offered), *offered]))
        self.assertEqual(receive(sock, 1), bytes([selected]))

    def credentials(self, plain):
        self.assertEqual(len(plain), 128)
        self.assertEqual(plain[:64].split(b'\0', 1)[0], USER.encode())
        self.assertEqual(plain[64:].split(b'\0', 1)[0], PASSWORD.encode())

    def rsa_exchange(self, sock, malformed=None):
        self.assertEqual(message(sock), b'\x01\x00RSA1\0\0\0\0')
        der = self.rsa.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.PKCS1)
        body = b'\x01\x00' + u32(len(der)) + der + b'\0'
        if malformed == 'short':
            body = b'\x01\x00'
        elif malformed == 'length':
            body = b'\x01\x00' + u32(4096) + der
        elif malformed == 'der':
            body = b'\x01\x00' + u32(8) + b'not-a-key' + b'\0'
        sock.sendall(wrapped(body))
        if malformed:
            return None
        return message(sock)

    def rsa_auth(self, sock, malformed=None, result=0):
        response = self.rsa_exchange(sock, malformed)
        if response is None:
            return None
        self.assertEqual(response[:8], b'\x01\x00RSA1\x00\x01')
        size = int.from_bytes(response[136:138], 'little')
        self.assertEqual(size, 256)
        self.assertEqual(len(response), 138 + size)
        key = self.rsa.decrypt(response[138:], padding.PKCS1v15())
        self.assertEqual(len(key), 16)
        self.credentials(decrypt(key, response[8:136]))
        sock.sendall(u32(result))
        return key

    def srp_auth(self, sock, malformed=None, modulus=N, g=2, account=USER, rsa_srp=False):
        size = modulus.bit_length() // 8

        def pad(n):
            return integer(n, size)

        rsa_header = b'\x01\0RSA1\0\2'
        expected = field(b'') + field(account.encode()) + field(b'') + opaque(b'')
        if rsa_srp:
            packet = self.rsa_exchange(sock)
            self.assertEqual(packet[:10], rsa_header + u16(256))
            self.assertEqual(packet[266:], bytes(384))
            identity = self.rsa.decrypt(packet[10:266], padding.PKCS1v15())
            self.assertEqual(identity, wrapped(expected))
        else:
            self.assertEqual(message(sock), wrapped(expected))
        salt = bytes(range(32 if modulus == N4096 else 16))
        iterations = 32000 if modulus == N4096 else 1000
        stretched = hashlib.pbkdf2_hmac('sha512', PASSWORD.encode(), salt, iterations, 128)
        x = int.from_bytes(sha(salt + sha(b':' + stretched)), 'big')
        v = pow(g, x, modulus)
        # Server exponent and verifier, independent of the client's exponent.
        b = int.from_bytes(os.urandom(64), 'big')
        k = int.from_bytes(sha(pad(modulus) + pad(g)), 'big')
        B = (k * v + pow(g, b, modulus)) % modulus
        prime, generator, public = pad(modulus), bytes([g]), pad(B)
        if malformed == 'reject-user':
            sock.sendall(wrapped(b'\x01'))
            return None
        if malformed == 'outer-length':
            sock.sendall(u32(0x80000000))
            return None
        if malformed == 'zero-B':
            public = bytes(size)
        if malformed == 'group':
            generator = b'\x03'
        rounds = 0 if malformed == 'iterations-zero' else iterations
        if malformed == 'iterations-large':
            rounds = 1000001
        options = b'mda=SHA-512,replay_detection,conf+int=ChaCha20-Poly1305'
        if modulus == N4096:
            options += b',kdf=SALTED-SHA512-PBKDF2'
        invalid_options = {
            'digest': b'mda=SHA-256',
            'no-replay': b'mda=SHA-512,conf+int=ChaCha20-Poly1305',
            'no-cipher': b'mda=SHA-512,replay_detection',
            'duplicate': options + b',replay_detection',
            'unknown': options + b',mandatory=unsupported',
            'bad-cipher': b'mda=SHA-512,replay_detection,conf+int=unknown',
        }
        if malformed in invalid_options:
            options = invalid_options[malformed]
        if malformed == 'variant':
            options = b'mda=SHA-512,kdf=SALTED-SHA512-PBKDF2'
        step = b'\1' if malformed == 'variant' else b'\0'
        if malformed == 'step':
            step = b'\xff'
        challenge = (step + field(prime) + field(generator) + opaque(salt)
                     + field(public) + struct.pack('!Q', rounds) + field(options))
        body = wrapped(challenge)
        if malformed == 'inner-length':
            body = u32(len(challenge) + 1) + challenge
        if malformed == 'truncated':
            body = wrapped(challenge[:10])
        if rsa_srp:
            body = u32(2) + field(body)
            if malformed == 'section-length':
                body = body[:4] + u16(len(body)) + body[6:]
                sock.sendall(wrapped(body))
                return None
        sock.sendall(wrapped(body))
        if malformed in invalid_options or malformed in (
                'zero-B', 'group', 'step', 'iterations-zero', 'iterations-large', 'inner-length', 'truncated'):
            return None
        response = message(sock)
        if rsa_srp:
            self.assertEqual(response[:8], rsa_header)
            size_field = int.from_bytes(response[8:10], 'big')
            self.assertEqual(response[10 + size_field:], bytes(384))
            if modulus == N4096:
                self.assertEqual(len(response), 1076)
                self.assertEqual(size_field, 682)
            response = response[10:10 + size_field]
        elif modulus == N4096:
            # Wire lengths from the macOS log including both length fields.
            self.assertEqual(len(body) + 4, 1163)
            self.assertEqual(len(response) + 4, 686)
        evidence = inner(response)
        A_bytes = evidence.field()
        A = int.from_bytes(A_bytes, 'big')
        self.assertEqual(len(A_bytes), size)
        self.assertTrue(0 < A < modulus)
        proof = evidence.field(1)
        self.assertEqual(evidence.field(), options)
        client_iv = evidence.field(1)
        self.assertEqual(len(client_iv), 16)
        if malformed == 'replay':
            self.assertNotEqual(self.previous_iv, client_iv)
            self.assertNotEqual(self.previous_public, A_bytes)
        self.previous_iv, self.previous_public = client_iv, A_bytes
        evidence.done()
        u = int.from_bytes(sha(pad(A) + pad(B)), 'big')
        shared = pow((A * pow(v, u, modulus)) % modulus, b, modulus)
        K = sha(pad(shared))
        xor = bytes(a ^ c for a, c in zip(sha(pad(modulus)), sha(pad(g))))
        expected = sha(xor + sha(b'') + salt + pad(A) + pad(B) + K)
        self.assertTrue(hmac.compare_digest(proof, expected), 'client SRP proof mismatch')
        if malformed == 'reject-proof':
            sock.sendall(wrapped(b'\x01'))
            return None
        server_proof = sha(pad(A) + expected + K)
        if malformed == 'bad-proof':
            server_proof = bytes([server_proof[0] ^ 1]) + server_proof[1:]
        selected = b'conf+int=unsupported' if malformed == 'layer' else b''
        iv = bytes(16)
        if malformed == 'variant':
            selected = b'mda=sha-512,kdf=SALTED-SHA512-PBKDF2'
            iv = bytes(12)
        if malformed == 'stripped':
            selected = b'mda=SHA-512'
        if malformed == 'echo':
            selected = options
        if malformed == 'missing-iv':
            iv = b''
        maximum = 4096 if malformed == 'sasl-records' else 0
        confirmation = opaque(server_proof) + opaque(iv) + field(selected) + u32(maximum)
        if malformed == 'replay':
            confirmation = self.previous_confirmation
        self.previous_confirmation = confirmation
        token = wrapped(confirmation)
        if rsa_srp:
            token = u32(0) + field(token)
            if malformed == 'bad-final':
                token = token[:-1]
        sock.sendall(wrapped(token))
        return hashlib.sha256(K).digest()[:16]

    def security_result(self, sock, value=0):
        sock.sendall(u32(value) + (wrapped(b'local rejection') if value else b''))

    def initialise(self, sock, apple=True, caps=(0x17, 0x10), width=64, height=64):
        self.assertEqual(receive(sock, 1), b'\x81' if apple else b'\x01')
        name = b'Local test desktop'
        if apple:
            bitmap = bytearray(16)
            for command in caps:
                bitmap[command // 8] |= 1 << (7 - command % 8)
            name = b'\0\0' + u32(0x52) + bitmap + name
        pixel = struct.pack('!BBBBHHHBBB3x', 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        sock.sendall(u16(width) + u16(height) + pixel + wrapped(name))

    def inputs(self, sock, key=None, caps=(0x17, 0x10)):
        seen_key = seen_pointer = False
        for _ in range(20):
            kind = receive(sock, 1)[0]
            if kind == 0:  # SetPixelFormat
                receive(sock, 19)
            elif kind == 2:  # SetEncodings
                header = receive(sock, 3)
                encodings = receive(sock, int.from_bytes(header[1:], 'big') * 4)
                self.assertIn(u32(0), [encodings[i:i+4] for i in range(0, len(encodings), 4)])
            elif kind == 3:
                receive(sock, 9)
            elif kind == 4:
                self.assertIsNone(key, 'Apple key must use encrypted input')
                self.assertEqual(receive(sock, 7), b'\x01\0\0' + u32(ord('a')))
                seen_key = True
            elif kind == 5:
                self.assertTrue(key is None or 0x10 not in caps)
                self.assertEqual(receive(sock, 5), (b'\x02' if key else b'\x04') + u16(10) + u16(20))
                seen_pointer = True
            elif kind in (0x10, 0x17):
                self.assertIsNotNone(key)
                if kind == 0x17:
                    self.assertIn(0x17, caps)
                    self.assertEqual(receive(sock, 9), b'\0\0\x16\0\x01\0\x0c\0\0')
                else:
                    self.assertIn(0x10, caps)
                    self.assertEqual(receive(sock, 1), b'\0')
                plain = decrypt(key, receive(sock, 16))
                if plain[0] == 255:
                    self.assertEqual(kind, 0x17 if 0x17 in caps else 0x10)
                    self.assertEqual(plain[:6], b'\xff\x01' + u32(ord('a')))
                    self.assertEqual(plain[10], 0)
                    seen_key = True
                else:
                    self.assertEqual(kind, 0x10)
                    self.assertEqual(plain[:6], bytes(6))
                    self.assertEqual(plain[10:], b'\xff\x02' + u16(10) + u16(20))
                    seen_pointer = True
            else:
                self.fail('unexpected client message 0x%02x' % kind)
            if seen_key and seen_pointer:
                return
        self.fail('client did not send both input events')

    def test_rsa_success_and_capabilities(self):
        for caps, protection in (((0x17, 0x10), 3), ((0x10,), 3), ((0x17,), 2)):
            with self.subTest(caps=caps), self.client(protection=protection) as sock:
                self.negotiate(sock, [1, 33], 33)
                key = self.rsa_auth(sock)
                self.security_result(sock)
                self.initialise(sock, caps=caps)
                self.inputs(sock, key, caps)

    def test_srp_preferred_success(self):
        with self.client(protection=3) as sock:
            self.negotiate(sock, [1, 33, 36], 36)
            key = self.srp_auth(sock)
            self.security_result(sock)
            self.initialise(sock)
            self.inputs(sock, key)

    def test_discovered_mac_first_pixels(self):
        for kind in (33, 36):
            with self.subTest(kind=kind), self.client(messages=1, env={'TEST_DISCOVERY': '1'}) as sock:
                self.negotiate(sock, [30, 2, 33] + ([36] if kind == 36 else []), kind)
                key = self.srp_auth(sock) if kind == 36 else self.rsa_auth(sock)
                self.security_result(sock)
                self.initialise(sock, caps=(0x10, 0x17, 0x21))
                viewer = receive(sock, 66)
                self.assertEqual(viewer[:6], b'\x21\0\0\x3e\0\1')
                self.assertEqual(viewer[34:], b'\xb0\0\x08' + bytes(29))
                self.assertEqual(receive(sock, 20)[0], 0)
                header = receive(sock, 4)
                self.assertEqual(header[0], 2)
                encodings = [receive(sock, 4) for _ in range(int.from_bytes(header[2:], 'big'))]
                self.assertIn(u32(0), encodings)
                self.assertIn(u32(6), encodings)
                self.assertEqual(receive(sock, 10), b'\x03\0' + bytes(4) + u16(64) * 2)
                sock.sendall(rectangle(0, b'\x11\x22\x33\0' * 4096, size=64))
                self.inputs(sock, key)

    def test_apple_rejection_without_reason(self):
        for kind in (33, 36):
            with self.subTest(kind=kind), self.client(success=False) as sock:
                self.negotiate(sock, [kind], kind)
                self.srp_auth(sock) if kind == 36 else self.rsa_auth(sock)
                sock.sendall(u32(1))

    def test_stalled_apple_handshake(self):
        with self.client(success=False, env={'TEST_TIMEOUT': '1'}) as sock:
            self.negotiate(sock, [33], 33)
            self.assertEqual(message(sock), b'\x01\x00RSA1\0\0\0\0')

    def test_display_retry_and_timeout(self):
        with self.client(env={'TEST_RETRY': '1'}) as sock:
            key = self.start_records(sock)
            self.assertEqual(receive(sock, 10), b'\x03\0' + bytes(4) + u16(64) * 2)
            self.assertEqual(sock.recv(1, socket.MSG_PEEK), b'\x17')
            self.inputs(sock, key)

    def test_srp_confirmation_variant(self):
        with self.client(protection=3) as sock:
            self.negotiate(sock, [36], 36)
            key = self.srp_auth(sock, 'variant')
            self.security_result(sock)
            self.initialise(sock)
            self.inputs(sock, key)

    def test_black_or_partial_first_update(self):
        for size in (1, 64):
            with self.subTest(size=size), self.client(messages=1, env={'TEST_BLANK': '1'}) as sock:
                key = self.start_records(sock)
                sock.sendall(rectangle(0, b'\0\0\0\xff' * size * size, size=size))
                self.assertEqual(receive(sock, 10)[:2], b'\x03\x01')
                self.assertEqual(receive(sock, 10), b'\x03\0' + bytes(4) + u16(64) * 2)
                sock.sendall(rectangle(0, b'\x11\x22\x33\0' * 4096, size=64))
                self.assertEqual(receive(sock, 10)[:2], b'\x03\x01')
                self.inputs(sock, key)

    def check_formats(self, sock, compressed):
        self.assertEqual(receive(sock, 20)[0], 0)
        header = receive(sock, 4)
        self.assertEqual(header[0], 2)
        encodings = [receive(sock, 4) for _ in range(int.from_bytes(header[2:], 'big'))]
        self.assertIn(u32(0), encodings)
        self.assertEqual(u32(16) in encodings, compressed)
        self.assertIn(struct.pack('!i', -267), encodings)

    def test_black_4k_zrle_then_recover(self):
        w, h = 3840, 2160
        for security in (36, -2):
            with self.subTest(security=security), self.client(
                    security, messages=1, env={'TEST_BLANK': '4k'}) as sock:
                key = self.start_records(sock, security == -2, w, h)
                stream = zlib.compressobj()
                # 60 by 34 solid-black ZRLE tiles. Keep the stream open.
                for _ in range(2):
                    packed = stream.compress(b'\x01\0\0\0' * (60 * 34)) + stream.flush(zlib.Z_SYNC_FLUSH)
                    sock.sendall(struct.pack('!BBHHHHHi', 0, 0, 1, 0, 0, w, h, 16) + wrapped(packed))
                    self.assertEqual(receive(sock, 10)[:2], b'\x03\x01')
                    if _ == 1:
                        self.check_formats(sock, False)
                    self.assertEqual(receive(sock, 10), b'\x03\0' + bytes(4) + u16(w) + u16(h))
                sock.sendall(struct.pack('!BBHHHHHi', 0, 0, 1, 0, 0, w, h, 0))
                sock.sendall(b'\x11\x22\x33\0' * (w * h))
                self.assertEqual(receive(sock, 10)[:2], b'\x03\x01')
                self.check_formats(sock, True)
                self.assertEqual(sock.recv(1, socket.MSG_PEEK), b'\x17')
                self.inputs(sock, key)

    def test_black_desktop_stops_refreshing(self):
        with self.client(messages=1, env={'TEST_BLANK': 'dark'}) as sock:
            key = self.start_records(sock)
            for _ in range(2):
                sock.sendall(rectangle(0, bytes(4 * 4096), size=64))
                self.assertEqual(receive(sock, 10)[:2], b'\x03\x01')
                if _ == 1:
                    self.check_formats(sock, False)
                self.assertEqual(receive(sock, 10)[:2], b'\x03\0')
            self.check_formats(sock, True)
            self.assertEqual(receive(sock, 10)[:2], b'\x03\0')
            self.assertEqual(sock.recv(1, socket.MSG_PEEK), b'\x17')
            self.inputs(sock, key)

    def test_4k_type33(self):
        width, height = 3840, 2160
        pixels = b'\x11\x22\x33\0' * width * height
        compressor = zlib.compressobj()
        packed = compressor.compress(pixels) + compressor.flush(zlib.Z_SYNC_FLUSH)
        for encoding, body in ((0, pixels), (6, wrapped(packed))):
            with self.subTest(encoding=encoding), self.client(messages=1, env={'TEST_DISCOVERY': '1'}) as sock:
                self.negotiate(sock, [33], 33)
                key = self.rsa_auth(sock)
                self.security_result(sock)
                self.initialise(sock, width=width, height=height)
                self.assertEqual(receive(sock, 20)[0], 0)
                header = receive(sock, 4)
                receive(sock, int.from_bytes(header[2:], 'big') * 4)
                self.assertEqual(receive(sock, 10), b'\x03\0' + bytes(4) + u16(width) + u16(height))
                sock.sendall(struct.pack('!BBHHHHHi', 0, 0, 1, 0, 0, width, height, encoding))
                sock.sendall(body)
                self.inputs(sock, key)

    def test_rsa_srp_4096(self):
        account = 'test-ñ-用户'
        with self.client(-2, username=account, protection=3) as sock:
            self.negotiate(sock, [30, 36, 33], 33)
            key = self.srp_auth(sock, modulus=N4096, g=5, account=account, rsa_srp=True)
            self.security_result(sock)
            self.initialise(sock)
            self.inputs(sock, key)

    def test_rsa_srp_rejections(self):
        for case in ('section-length', 'inner-length', 'group', 'reject-proof',
                     'bad-proof', 'bad-final', 'result'):
            with self.subTest(case=case), self.client(-2, success=False) as sock:
                self.negotiate(sock, [33, 36], 33)
                self.srp_auth(sock, case, rsa_srp=True)
                if case == 'result':
                    self.security_result(sock, 1)

    def test_rsa_srp_key_and_size(self):
        for name in ('reject-key', 'é' * 118):
            with self.subTest(name=name), self.client(-2, success=False, username=name) as sock:
                self.negotiate(sock, [33], 33)
                self.rsa_exchange(sock, 'reject-key')
                self.assertEqual(sock.recv(1), b'')

    def test_rsa_srp_encrypted_session(self):
        with self.client(-2, protection=4, messages=2) as sock:
            key = self.start_records(sock, rsa_srp=True)
            channel = Records(key)
            sock.sendall(rectangle(-267, u32(1) + u32(128)) +
                         channel.wrap(rectangle(0, b'\x11\x22\x33\0', size=1)))
            for _ in range(2):
                self.assertEqual(channel.read(sock)[0], 3)
            self.protected_input(sock, channel, key)

    def test_srp_direct_utf8_account(self):
        account = 'test-ñ-用户'
        with self.client(36, username=account, protection=3) as sock:
            self.negotiate(sock, [30, 33, 36, 35], 36)
            key = self.srp_auth(sock, modulus=N4096, g=5, account=account)
            self.security_result(sock)
            self.initialise(sock)
            self.inputs(sock, key)

    def test_srp_direct_rejection_no_fallback(self):
        with self.client(success=False) as sock:
            self.negotiate(sock, [30, 33, 36, 35], 36)
            self.srp_auth(sock, 'reject-proof', modulus=N4096, g=5)
            try:
                self.assertEqual(sock.recv(1), b'')
            except ConnectionResetError:
                pass  # The one-byte rejection body can remain unread.

    def test_srp_4096(self):
        with self.client(36, protection=3) as sock:
            self.negotiate(sock, [36], 36)
            key = self.srp_auth(sock, modulus=N4096, g=5)
            self.security_result(sock)
            self.initialise(sock)
            self.inputs(sock, key)

    def test_explicit_apple_types(self):
        for security in (33, 36):
            with self.subTest(security=security), self.client(security, protection=3) as sock:
                self.negotiate(sock, [33, 36], security)
                key = self.rsa_auth(sock) if security == 33 else self.srp_auth(sock)
                self.security_result(sock)
                self.initialise(sock)
                self.inputs(sock, key)

    def test_rejected_rsa_key_and_overlong_user(self):
        with self.client(33, username='reject-key', success=False) as sock:
            self.negotiate(sock, [33], 33)
            self.rsa_auth(sock, 'reject-key')
            self.assertEqual(sock.recv(1), b'')
        with self.client(33, username='é' * 32, success=False) as sock:
            sock.sendall(b'RFB 003.889\n')
            receive(sock, 12)
            sock.sendall(b'\x01\x21')
            self.assertEqual(sock.recv(1), b'')

    def test_rsa_malformed(self):
        for malformed in ('short', 'length', 'der'):
            with self.subTest(malformed=malformed), self.client(success=False) as sock:
                self.negotiate(sock, [33], 33)
                self.rsa_auth(sock, malformed)

    def test_rsa_both_results(self):
        for first, second in ((1, 0), (0, 1)):
            with self.subTest(first=first, second=second), self.client(success=False) as sock:
                self.negotiate(sock, [33], 33)
                self.rsa_auth(sock, result=first)
                if not first:
                    self.security_result(sock, second)

    def test_srp_rejections(self):
        for malformed in ('reject-user', 'outer-length', 'zero-B', 'group', 'step',
                          'iterations-zero', 'iterations-large', 'inner-length',
                          'truncated', 'reject-proof', 'bad-proof', 'layer', 'digest'):
            with self.subTest(malformed=malformed), self.client(success=False) as sock:
                self.negotiate(sock, [36], 36)
                self.srp_auth(sock, malformed)

    def test_srp_security_options(self):
        for case in ('no-replay', 'no-cipher', 'duplicate', 'unknown', 'bad-cipher',
                     'stripped', 'missing-iv', 'sasl-records'):
            with self.subTest(case=case), self.client(36, success=False) as sock:
                self.negotiate(sock, [36], 36)
                self.srp_auth(sock, case)

    def test_srp_replayed_confirmation(self):
        with self.client(36, protection=3) as sock:
            self.negotiate(sock, [36], 36)
            key = self.srp_auth(sock, 'echo', modulus=N4096, g=5)
            self.security_result(sock)
            self.initialise(sock)
            self.inputs(sock, key)
        with self.client(36, success=False) as sock:
            self.negotiate(sock, [36], 36)
            self.srp_auth(sock, 'replay', modulus=N4096, g=5)

    def test_srp_security_result_rejection(self):
        with self.client(success=False) as sock:
            self.negotiate(sock, [36], 36)
            self.srp_auth(sock)
            self.security_result(sock, 1)

    def test_missing_input_capabilities_fails_closed(self):
        for security in (33, 36):
            with self.subTest(security=security), self.client(success=False) as sock:
                self.negotiate(sock, [security], security)
                if security == 33:
                    self.rsa_auth(sock)
                else:
                    self.srp_auth(sock)
                self.security_result(sock)
                self.initialise(sock, caps=())

    def test_apple_init_rejects_bad_prefix_or_session_selection(self):
        for prefix in (b'\0\0', b'\0\0' + u32(0x56) + b'\xff' * 16):
            with self.client(33, success=False) as sock:
                self.negotiate(sock, [33], 33)
                self.rsa_auth(sock)
                self.security_result(sock)
                self.assertEqual(receive(sock, 1), b'\x81')
                sock.sendall(u16(64) * 2 + bytes(16) + wrapped(prefix))
                self.assertEqual(sock.recv(1), b'')

    def test_automatic_password_only_profile(self):
        with self.client(protection=0, username='') as sock:
            self.negotiate(sock, [33, 36, 1], 1)
            self.security_result(sock)
            self.initialise(sock, apple=False)
            self.inputs(sock)

    def test_non_apple_none(self):
        with self.client(protection=0, username='') as sock:
            self.negotiate(sock, [1], 1, apple=False, reply_apple=False)
            self.security_result(sock)
            self.initialise(sock, apple=False)
            self.inputs(sock)

    def test_policy_rejects_downgrades(self):
        for policy in (-5, -4, -3, -2, -1, 18, 19, 33, 36):
            with self.subTest(policy=policy), self.client(policy, success=False) as sock:
                sock.sendall(b'RFB 003.889\n')
                receive(sock, 12)
                offered = [1, 2, 30] + [t for t in (33, 36) if {-5: 33, -4: 33, -3: 36, -2: 33}.get(policy, policy) != t]
                sock.sendall(bytes([len(offered), *offered]))
                self.assertEqual(sock.recv(1), b'')
            with self.client(policy, success=False) as sock:
                sock.sendall(b'RFB 003.003\n')
                receive(sock, 12)
                sock.sendall(u32(1))
                self.assertEqual(sock.recv(1), b'')

    def test_tls_required_accepts_vencrypt_x509(self):
        # Ephemeral test certificate. The harness approves this fixture locally.
        host = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'localhost')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(host).issuer_name(host)
                .public_key(self.rsa.public_key()).serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .sign(self.rsa, hashes.SHA256()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.NamedTemporaryFile() as pem:
            pem.write(cert.public_bytes(serialization.Encoding.PEM))
            pem.write(self.rsa.private_bytes(serialization.Encoding.PEM,
                                             serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
            pem.flush()
            ctx.load_cert_chain(pem.name)
        with self.client(-1, protection=4) as sock:
            self.negotiate(sock, [1, 19], 19, apple=False, reply_apple=False)
            sock.sendall(b'\0\x02')
            self.assertEqual(receive(sock, 2), b'\0\x02')
            sock.sendall(b'\0\x02' + u32(256) + u32(260))
            self.assertEqual(receive(sock, 4), u32(260))
            sock.sendall(b'\x01')
            with ctx.wrap_socket(sock, server_side=True) as tls:
                self.security_result(tls)
                self.initialise(tls, apple=False)
                self.inputs(tls)

    def test_tls_required_rejects_vencrypt_plain_before_credentials(self):
        with self.client(-1, success=False) as sock:
            self.negotiate(sock, [1, 36, 19], 19, apple=False, reply_apple=False)
            sock.sendall(b'\0\x02')
            self.assertEqual(receive(sock, 2), b'\0\x02')
            sock.sendall(b'\0\x01' + u32(256))
            self.assertEqual(sock.recv(1), b'')

    def start_records(self, sock, rsa_srp=False, width=64, height=64):
        self.negotiate(sock, [36, 33], 33 if rsa_srp else 36)
        key = self.srp_auth(sock, rsa_srp=rsa_srp)
        self.security_result(sock)
        self.initialise(sock, width=width, height=height)
        self.assertEqual(receive(sock, 20)[0], 0)
        header = receive(sock, 4)
        self.assertEqual(header[0], 2)
        encodings = [receive(sock, 4) for _ in range(int.from_bytes(header[2:], 'big'))]
        self.assertIn(struct.pack('!i', -267), encodings)
        self.assertEqual(receive(sock, 10)[0], 3)
        return key

    def protected_input(self, sock, channel, key):
        data = channel.read(sock)
        self.assertEqual(data[:10], b'\x17\0\0\x16\0\x01\0\x0c\0\0')
        self.assertEqual(decrypt(key, data[10:]), b'\xff\x01' + u32(97) + bytes(6) + u16(198) + bytes(2))
        data = channel.read(sock)
        self.assertEqual(data[:2], b'\x10\0')
        self.assertEqual(decrypt(key, data[2:])[10:], b'\xff\x02' + u16(10) + u16(20))

    def request_full(self, sock, policy, supported=True):
        self.negotiate(sock, [1, 30, 33, 36], 36 if policy == -3 else 33)
        key = self.rsa_auth(sock) if policy == -5 else self.srp_auth(sock, rsa_srp=policy == -4)
        self.security_result(sock)
        if not supported:
            self.initialise(sock)
            self.assertEqual(sock.recv(1), b'')
            return
        self.initialise(sock, caps=(0x10, 0x12, 0x17, 0x21))
        self.assertEqual(receive(sock, 66)[:4], b'\x21\x00\x00\x3e')
        self.assertEqual(receive(sock, 12), bytes.fromhex('120000010001000100000001'))
        self.assertEqual(receive(sock, 8), bytes.fromhex('020000010000044f'))
        return key

    def install_full(self, sock, policy):
        key = self.request_full(sock, policy)
        channel = Records(os.urandom(16), os.urandom(16))
        sock.sendall(b'\x14\0\0\4\0\1\0\4' + channel.announcement(key))
        self.assertEqual(receive(sock, 8), bytes.fromhex('1200000200010000'))
        self.assertEqual(channel.read(sock)[:4], bytes(4))
        self.assertEqual(channel.read(sock)[:2], b'\x02\0')
        self.assertEqual(channel.read(sock), b'\x03\0' + bytes(4) + u16(64) * 2)
        return channel

    def test_native_full_session(self):
        for policy in (-3, -4, -5):
            with self.subTest(policy=policy), self.client(
                    policy, protection=5, messages=1, env={'TEST_FULL': '1', 'TEST_DISCOVERY': '1'}) as sock:
                channel = self.install_full(sock, policy)
                frame = rectangle(0, b'\x11\x22\x33\0' * 4096, size=64)
                # First packet stays buffered across the connected callback.
                sock.sendall(channel.wrap(frame[:7]) + channel.wrap(frame[7:]))
                self.assertEqual(channel.read(sock)[:2], b'\x03\1')
                self.protected_input(sock, channel, channel.key)
                self.assertEqual(channel.read(sock), b'\5\x08' + u16(11) + u16(12))
                self.assertEqual(channel.read(sock), b'\6\0\0\0' + u32(7) + b'private')

    def test_encrypted_startup_display(self):
        for policy in (-3, -4):
            for result in ('partial', 'black', 'recovered'):
                with self.subTest(policy=policy, result=result), self.client(
                        policy, protection=5, messages=1, env={'TEST_STARTUP': result}) as sock:
                    channel = self.install_full(sock, policy)
                    size = 1 if result == 'partial' else 64
                    for i in range(2):
                        rgb = b'\x11\x22\x33' if i and result == 'recovered' else bytes(3)
                        frame = rectangle(0, (rgb + b'\xff') * size * size, size=size)
                        sock.sendall(channel.wrap(frame))
                        self.assertEqual(channel.read(sock)[:2], b'\x03\x01')
                        if i == 0:
                            self.assertEqual(channel.read(sock)[:2], b'\x03\x00')
                    self.protected_input(sock, channel, channel.key)

    def test_native_full_rekey(self):
        with self.client(-3, protection=5, messages=2) as sock:
            channel = self.install_full(sock, -3)
            new = Records(os.urandom(16), os.urandom(16))
            change = rectangle(1103, u32(2) + encrypt(channel.key, new.key + new.iv))
            sock.sendall(channel.wrap(change))
            new.tx_id, new.rx_id = channel.tx_id, channel.rx_id
            self.assertEqual(new.read(sock)[0], 3)
            sock.sendall(new.wrap(b'\2'))
            self.protected_input(sock, new, new.key)

    def test_native_full_rejects_cleartext(self):
        for case in ('unavailable', 'pixels', 'metadata', 'bad-key', 'bad-size'):
            with self.subTest(case=case), self.client(-3, success=False) as sock:
                self.request_full(sock, -3, case != 'unavailable')
                if case == 'unavailable':
                    continue
                reply = {
                    'pixels': rectangle(0, b'', size=1),
                    'metadata': rectangle(-267, b''),
                    'bad-key': rectangle(1103, u32(1) + bytes(32)),
                    'bad-size': rectangle(1103, b'', size=1),
                }[case]
                sock.sendall(reply)
                self.assertEqual(sock.recv(1), b'')

    def test_native_full_first_record_required(self):
        for case in ('clear', 'sequence', 'checksum', 'empty', 'truncated'):
            with self.subTest(case=case), self.client(-4, success=False) as sock:
                channel = self.install_full(sock, -4)
                if case == 'sequence':
                    channel.tx_id = 1
                packet = channel.wrap(b'\2')
                if case == 'checksum':
                    packet = packet[:-1] + bytes([packet[-1] ^ 1])
                elif case == 'clear':
                    packet = b'\0\0'
                elif case == 'empty':
                    packet = channel.wrap(b'')
                elif case == 'truncated':
                    packet = packet[:6]
                sock.sendall(packet)
                if case == 'truncated':
                    sock.shutdown(socket.SHUT_WR)
                self.assertEqual(sock.recv(1), b'')

    def test_cbc_records_and_buffered_reads(self):
        with self.client(protection=4, messages=4) as sock:
            key = self.start_records(sock)
            channel = Records(key)
            # Coalesced raw announcement, split framebuffer update across two
            # records, then two Bells already buffered in the last record.
            update = rectangle(0, b'\x01\x02\x03\0', size=1)
            sock.sendall(rectangle(-267, u32(1) + u32(128)) +
                         channel.wrap(update[:3]) + channel.wrap(update[3:] + b'\x02\x02'))
            for _ in range(2):
                self.assertEqual(channel.read(sock)[0], 3)
            self.protected_input(sock, channel, key)

    def test_comcryption_and_rekey(self):
        with self.client(protection=4, messages=4) as sock:
            login = self.start_records(sock)
            first, second = Records(os.urandom(16), os.urandom(16)), Records(os.urandom(16), os.urandom(16))
            first.tx_id = 3  # Some Macs start partway through the first sequence.
            sock.sendall(first.announcement(login) + first.wrap(b'\x14\0\0\x04\0\x01\0\x04') +
                         first.wrap(second.announcement(login)) + second.wrap(b'\x02'))
            for channel in (first, second):
                self.assertEqual(channel.read(sock)[0], 3)
            self.protected_input(sock, second, second.key)

    def test_cbc_to_comcryption_and_large_clipboard(self):
        with self.client(protection=4, messages=2, clipboard=True) as sock:
            login = self.start_records(sock)
            cbc = Records(login)
            channel = Records(os.urandom(16), os.urandom(16))
            sock.sendall(rectangle(-267, u32(1) + u32(128)) +
                         cbc.wrap(channel.announcement(login)))
            self.assertEqual(cbc.read(sock)[0], 3)
            self.assertEqual(channel.read(sock)[0], 3)
            self.protected_input(sock, channel, channel.key)
            self.assertEqual(channel.read(sock), b'\x06\0\0\0' + u32(100000))
            self.assertEqual(channel.read(sock) + channel.read(sock), b'c' * 100000)

    def test_record_errors_are_fatal(self):
        for case in ('unsupported', 'empty-key', 'bad-length', 'checksum', 'sequence', 'padding'):
            with self.subTest(case=case), self.client(success=False, messages=2) as sock:
                key = self.start_records(sock)
                channel = Records(os.urandom(16), os.urandom(16))
                if case == 'unsupported':
                    sock.sendall(rectangle(-267, u32(2) + u32(128)))
                    continue
                if case == 'empty-key':
                    sock.sendall(rectangle(1103, u32(1) + bytes(32)))
                    continue
                if case == 'padding':
                    channel = Records(key)
                    sock.sendall(rectangle(-267, u32(1) + u32(128)))
                else:
                    sock.sendall(channel.announcement(key))
                self.assertEqual(channel.read(sock)[0], 3)
                if case == 'sequence':
                    channel.tx_id = 8
                msg = channel.wrap(b'\x02', bad_padding=case == 'padding')
                if case == 'checksum':
                    msg = msg[:-1] + bytes([msg[-1] ^ 1])
                sock.sendall(u16(17) if case == 'bad-length' else msg)

    def test_explicit_vnc_keeps_38(self):
        # Fixed dummy challenge/known response for password 'local-test-password'.
        # VNC uses only its first eight bytes, with each key byte bit-reversed.
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:  # cryptography before the decrepit namespace
            from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
        key = bytes(int(format(b, '08b')[::-1], 2) for b in PASSWORD.encode()[:8])
        challenge = bytes(range(16))
        cipher = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
        expected = cipher.update(challenge) + cipher.finalize()
        with self.client(2, protection=0) as sock:
            self.negotiate(sock, [33, 36, 2], 2, reply_apple=False)
            sock.sendall(challenge)
            self.assertEqual(receive(sock, 16), expected)
            self.security_result(sock)
            self.initialise(sock, apple=False)
            self.inputs(sock)

    def test_explicit_ard_keeps_38(self):
        with self.client(30, protection=0) as sock:
            self.negotiate(sock, [33, 36, 30], 30, reply_apple=False)
            b = int.from_bytes(os.urandom(32), 'big')
            sock.sendall(u16(2) + u16(256) + integer(N) + integer(pow(2, b, N)))
            encrypted = receive(sock, 128)
            A = int.from_bytes(receive(sock, 256), 'big')
            self.assertTrue(0 < A < N)
            key = hashlib.md5(integer(pow(A, b, N))).digest()
            self.credentials(decrypt(key, encrypted))
            self.security_result(sock)
            self.initialise(sock, apple=False)
            self.inputs(sock)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        raise SystemExit('usage: test_apple.py /path/to/client [unittest options]')
    CLIENT = os.path.abspath(sys.argv.pop(1))
    unittest.main()
