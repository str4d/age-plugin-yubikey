"""Minimal age plugin v1 client for testing the *specified* binary, without pinentry."""
import asyncio
import base64
import binascii
import os


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _convertbits(data, frombits, tobits, pad):
    acc = bits = 0
    out = []
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & ((1 << tobits) - 1))
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & ((1 << tobits) - 1))
    elif bits >= frombits or ((acc << (tobits - bits)) & ((1 << tobits) - 1)):
        raise ValueError("invalid Bech32 padding")
    return out


def _bech32_polymod(values):
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ value
        for bit, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa,
                                         0x3d4233dd, 0x2a1462b3)):
            if (top >> bit) & 1:
                chk ^= generator
    return chk


def _bech32_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _decode_identity(value):
    value = value.lower()
    pos = value.rfind('1')
    check(pos > 0, "invalid identity stub")
    hrp, chars = value[:pos], value[pos + 1:]
    check(_bech32_polymod(_bech32_expand(hrp) + [_BECH32.index(c) for c in chars]) == 1,
          "invalid identity stub checksum")
    return hrp, bytes(_convertbits([_BECH32.index(c) for c in chars[:-6]], 5, 8, False))


def _encode_identity(hrp, payload):
    data = _convertbits(payload, 8, 5, True)
    values = _bech32_expand(hrp) + data + [0] * 6
    polymod = _bech32_polymod(values) ^ 1
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return (hrp + '1' + ''.join(_BECH32[value] for value in data + checksum)).upper()


def old_identity_stub(identity, kind):
    hrp, payload = _decode_identity(identity)
    check(hrp == "age-plugin-yubikey-", "unexpected identity stub prefix")
    expected_length = 38 if kind == "tag" else 42
    expected_version = 1 if kind == "tag" else 2
    check(len(payload) == expected_length and payload[5] == expected_version,
          "unexpected v2 identity stub format")
    # v2 keeps serial and slot, then stores its marker and 32-byte digest.
    # Tag stubs project the first four digest bytes as the legacy tag; hybrid
    # stubs carry that legacy tag explicitly after the hybrid-recipient digest.
    legacy_tag = payload[6:10] if kind == "tag" else payload[-4:]
    return _encode_identity(hrp, payload[:5] + legacy_tag)


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def check_labels(stanza_type, labels):
    expected = ['postquantum'] if stanza_type in ('mlkem768p256tag', 'mlkem768p256tagv2') else []
    check(labels == expected, 'recipient label does not match stanza family')


def stanza(header, body=b""):
    encoded = base64.b64encode(body).rstrip(b"=")
    lines = [encoded[i:i + 64] for i in range(0, len(encoded) + 1, 64)]
    return b"-> " + header.encode("ascii") + b"\n" + b"\n".join(lines) + b"\n"


async def exchange(binary, machine, commands, timeout, serial=None, pin=None, require_pin=False):
    proc = await asyncio.create_subprocess_exec(
        binary, "--age-plugin=" + machine, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )

    async def dialogue():
        extensions = stanza('extension-labels') if machine == 'recipient-v1' else b''
        proc.stdin.write(extensions + b"".join(stanza(*cmd) for cmd in commands) + stanza("done"))
        await proc.stdin.drain()
        replies = []
        labels = None
        pin_sent = False
        while True:
            header = await proc.stdout.readline()
            check(header.startswith(b"-> ") and header.endswith(b"\n"), "invalid plugin header")
            args = header[3:].decode("ascii").strip().split()
            body = bytearray()
            while True:
                line = await proc.stdout.readline()
                check(line.endswith(b"\n") and len(line) <= 65, "invalid plugin body line")
                line = line[:-1]
                try:
                    body.extend(base64.b64decode(line + b"=" * (-len(line) % 4), validate=True))
                except binascii.Error:
                    raise AssertionError("invalid plugin body encoding") from None
                if len(line) < 64:
                    break
            check(args, "empty plugin command")
            if args == ["done"]:
                break
            if args[0] in ("error", "file-key", "recipient-stanza"):
                replies.append((args, bytes(body)))
                if args[0] == "recipient-stanza":
                    check_labels(args[2], labels)
                response = stanza("ok")
            elif args[0] == "labels":
                labels = args[1:]
                response = stanza("ok")
            elif args[0] == "msg":
                response = stanza("ok")
            elif args[0] == "request-secret":
                check(pin is not None and not pin_sent and args == ["request-secret"] and
                      body == f"Enter PIN for YubiKey with serial {serial}".encode(),
                      "unexpected secret request (not sending a PIN)")
                pin_sent = True
                response = stanza("ok", pin.encode())
            elif args[0] in ("confirm", "request-public"):
                raise AssertionError("unexpected device selection or interaction request")
            else:
                response = stanza("unsupported")  # Protocol extension/grease.
            proc.stdin.write(response)
            await proc.stdin.drain()
        proc.stdin.close()
        check(await proc.wait() == 0, f"{machine} exited unsuccessfully")
        check(not require_pin or pin_sent, "PIN-always identity did not request a PIN")
        return replies

    try:
        return await asyncio.wait_for(dialogue(), timeout)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


def run(binary, machine, commands, timeout, **kwargs):
    return asyncio.run(exchange(binary, machine, commands, timeout, **kwargs))


def wrapped_stanza(binary, source, key, stanza_type, timeout):
    wrapped = run(binary, 'recipient-v1', [(source,), ('wrap-file-key', key)], timeout)
    check(len(wrapped) == 1 and wrapped[0][0][:3] == ['recipient-stanza', '0', stanza_type],
          f'recipient-v1 did not return a {stanza_type} stanza')
    return wrapped[0]


def exercise_missing_data(binary, identity, recipient, serial, pin, timeout):
    """Verify missing hybrid private data is reported as a stanza error.

    Both ways of addressing the key must still produce an encrypted stanza;
    decryption then fails with the stable plugin.rs diagnostic. PIN-protected
    identities must receive the PIN even on this failure path.
    """
    expected_error = (["error", "stanza", "0", "0"],
                      b"This YubiKey does not hold the ML-KEM private key for this key slot.")
    for source in ("add-recipient " + recipient, "add-identity " + identity):
        key = os.urandom(16)
        args, body = wrapped_stanza(binary, source, key, 'mlkem768p256tagv2', timeout)
        replies = run(binary, "identity-v1",
                      [("add-identity " + identity,), (" ".join(args), body)], timeout,
                      serial=serial, pin=pin, require_pin=True)
        check(replies == [expected_error],
              "identity-v1 did not report missing hybrid private data")


def exercise(binary, identity, old_identity, recipient, stanza_type, serial, pin, timeout,
             require_pin=False, legacy=None, legacy_eligible=False):
    # Typed identities write v2 and read the public v1 form. The 9-byte
    # identity must not match a typed stanza; v0 silently ignores it.
    for source in ("add-recipient " + recipient, "add-identity " + identity):
        key = os.urandom(16)
        args, body = wrapped_stanza(binary, source, key, stanza_type + 'v2', timeout)
        commands = [("add-identity " + identity,), (" ".join(args), body)]
        check(run(binary, "identity-v1", commands, timeout, serial=serial, pin=pin, require_pin=require_pin)
              == [(["file-key", "0"], key)], "identity-v1 did not recover the original file key")

    key = os.urandom(16)
    args, body = wrapped_stanza(binary, "add-identity " + identity, key, stanza_type + 'v2', timeout)
    check(not run(binary, 'identity-v1', [("add-identity " + old_identity,),
                                          (' '.join(args), body)], timeout),
          'legacy identity did not skip a typed stanza')

    if legacy_eligible:
        key = os.urandom(16)
        args, body = wrapped_stanza(binary, "add-identity " + old_identity, key, 'piv-p256', timeout)
        check(run(binary, "identity-v1", [("add-identity " + old_identity,),
                                           (" ".join(args), body)], timeout,
                  serial=serial, pin=pin, require_pin=require_pin) == [(["file-key", "0"], key)],
              "legacy piv-p256 stanza was not decrypted")
    else:
        replies = run(binary, 'recipient-v1', [("add-identity " + old_identity,),
                                               ('wrap-file-key', key)], timeout)
        check(len(replies) == 1 and replies[0][0] == ["error", "identity", "0"],
              'ineligible legacy identity did not return the exact identity error')
    check(not run(binary, "identity-v1", [("add-identity " + identity,),
                  ("recipient-stanza 0 unrelated", b"ignored")], timeout),
          "an unrelated stanza was not ignored")
