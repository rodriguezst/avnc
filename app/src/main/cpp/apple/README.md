# Apple Screen Sharing

Choose a mode in **Advanced → Security** in the profile editor. For a Mac
that supports it, **Encrypted Mac RSA+SRP (33)** protects the account name
during login and requires encryption for desktop traffic.

| Login | Profile or URI value | Value with required encryption | Account name |
| --- | --- | --- | --- |
| Mac Authentication (33 subtype 1) | 33 | -5 | Encrypted |
| Mac RSA+SRP (33 subtype 2) | -2 | -4 | Encrypted |
| Apple SRP (36) | 36 | -3 | Visible during login |

Negative values are AVNC profile choices. The corresponding RFB security
type on the wire is 33 or 36. **macOS (ARD 30)** remains available.

On RFB 3.889, **Automatic** prefers Type 36 and then Type 33 subtype 1
for discovered Macs, blank profiles and profiles with an account name.
A saved password without a username preserves conventional login when
offered. An Apple-only server can still prompt for an account. A failed
Apple login ends the connection.

## Trust and authentication

Both Type 33 methods ask you to verify the SHA-256 fingerprint of the
Mac's RSA key on first use and after a key change. They share the saved
key for the host and port. Clearing trusted certificates forgets these keys.

* **Mac Authentication** encrypts the credentials with a random AES key
  and wraps that key with RSA. The private key holder can recover the
  password. Each credential field must fit in 63 UTF-8 bytes.
* **Mac RSA+SRP** encrypts the account name with the verified RSA key,
  then uses the same SRP proof and key derivation as **Apple SRP**.
  Both require a valid server proof and a successful RFB SecurityResult.

## Checking session encryption

Open the toolbar shield after connecting. An encrypted Apple profile
should report **Apple session encryption is active (ComCryption,
AES-128-CBC)**. Look for `Apple: native session encryption confirmed in
both directions` in **Settings → Tools → Logs**.

These profiles require a protected response before opening the desktop.
The screen, clipboard and input, including scrolling, use the encrypted
channel. Login and initial metadata such as desktop name and dimensions
precede that channel. Missing support, a failed transition or an invalid
record closes the connection without a cleartext retry.

**Automatic and ordinary Apple logins can leave the screen and clipboard
unencrypted.** The shield shows which inputs are protected. AVNC requires
an encrypted keyboard command, preferring 0x17 over 0x10. Command 0x10
also protects ordinary pointer events when available. Wheel events use
standard RFB. The shield reports an SSH tunnel separately, since it
protects traffic only as far as the SSH host.

For conventional RFB servers, **Require TLS encryption** (profile value
-1) requires a TLS session before RFB initialization. It excludes Apple
login methods and rejects cleartext VeNCrypt subtypes.

## Implementation notes

* The SRP exchange follows the [Apple interoperability notes](https://github.com/renegadelink/iShareScreen/blob/main/docs/apple_vnc_rfc.md)
  and the direct identity field order in [LibVNCServer PR 698](https://github.com/LibVNC/libvncserver/pull/698).
  AVNC uses SHA-512, PBKDF2 and RFC 5054 groups of 2048, 3072 or 4096 bits.
  It validates the Apple options and returns them in their original order.
  The replay detection and ChaCha20-Poly1305 options must appear together.
  These login options alone do not establish session encryption. AVNC
  expects RFB SecurityResult after confirmation and rejects requests for
  SASL application records.
* For required encryption, AVNC requests command 0x12 and advertises
  encoding 1103 before requesting pixels. It accepts a single 1103 or
  -301 encryption rectangle, installs the keys and sends the final
  control message. The [reference implementation](https://github.com/renegadelink/iShareScreen/blob/main/src/isharescreen/proxy/protocol/negotiation.py#L500-L549)
  uses this exchange for High Performance sessions. AVNC uses Standard
  ClientInit (0x81) and ordinary RFB encodings without video or audio
  negotiation. Both encrypted SRP modes worked in a live Android and Mac
  test. Encrypted subtype 1 and rekeying have only been tested locally.
* Ordinary Apple profiles also handle server-initiated transitions.
  The interpretation of -267 mode 1 as length-framed AES-CBC with an
  ECB-wrapped IV is based on local fixtures and remains unverified on
  macOS. Check the shield again after a transition. Earlier traffic may
  have been cleartext.

## Black screen after idle

Some Macs initially return a full black frame after idle. If it stays
black after a refresh, AVNC can reconnect once before opening the desktop.
The retry preserves the negotiated login type and any required encryption.
A genuinely black desktop can also trigger it. Login and encryption errors
never trigger this retry.

Look for `Apple: full display still black after refresh, reconnecting once`
in the session log. The second connection goes straight to the desktop.
If still black, it requests up to three full refreshes in place. The second
refresh temporarily uses raw encoding, which can exceed 30 MiB at 4K.

## Build and tests

CMake applies two patches to build-local copies of the pinned LibVNCClient
sources. The protocol hooks are separate from the ZRLE alignment and
OpenSSL lifetime fixes. The Android build uses the existing vcpkg LibreSSL
dependency. The submodule working tree stays untouched.

The host tests use socket pairs and ephemeral keys. They require the
initialized LibVNCClient submodule, Git, CMake, a C compiler, OpenSSL or
LibreSSL development files, zlib, libjpeg and Python 3 with cryptography.
Run from the repository root.

```sh
cmake -S app/src/test/native -B build/apple
cmake --build build/apple --target client
ctest --test-dir build/apple --output-on-failure
./gradlew :app:testDebugUnitTest
```

Android instrumentation tests cover host key storage. For live checks
on an authorized Mac, verify key confirmation and rejection, scrolling,
pointer buttons, clipboard, view-only mode and reconnection after idle.
