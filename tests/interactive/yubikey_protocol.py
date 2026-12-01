"""Minimal age plugin v1 client for testing the *specified* binary, without pinentry."""
import asyncio
import base64
import binascii
import os


def check(ok, message):
    if not ok:
        raise AssertionError(message)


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
                    expected = "postquantum" if args[2] == "mlkem768p256tag" else None
                    check(labels == ([expected] if expected else []),
                          "recipient label does not match stanza family")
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
        wrapped = run(binary, "recipient-v1", [(source,), ("wrap-file-key", key)], timeout)
        check(len(wrapped) == 1 and wrapped[0][0][:3] ==
              ["recipient-stanza", "0", "mlkem768p256tag"],
              "recipient-v1 did not return an mlkem768p256tag stanza")
        args, body = wrapped[0]
        replies = run(binary, "identity-v1",
                      [("add-identity " + identity,), (" ".join(args), body)], timeout,
                      serial=serial, pin=pin, require_pin=True)
        check(replies == [expected_error],
              "identity-v1 did not report missing hybrid private data")


def exercise(binary, identity, recipient, stanza_type, serial, pin, timeout, require_pin=False, legacy=None):
    # The stub should wrap to the preferred recipient. Test the legacy encoding
    # separately so a working preferred stanza can't mask a broken legacy one.
    sources = [("add-recipient " + recipient, stanza_type), ("add-identity " + identity, stanza_type)]
    if legacy is not None:
        sources.append(("add-recipient " + legacy, "piv-p256"))
    for source, expected in sources:
        key = os.urandom(16)
        wrapped = run(binary, "recipient-v1", [(source,), ("wrap-file-key", key)], timeout)
        check(len(wrapped) == 1 and wrapped[0][0][:3] == ["recipient-stanza", "0", expected],
              f"recipient-v1 did not return a {expected} stanza")
        args, body = wrapped[0]
        commands = [("add-identity " + identity,), (" ".join(args), body)]
        check(run(binary, "identity-v1", commands, timeout, serial=serial, pin=pin, require_pin=require_pin)
              == [(["file-key", "0"], key)], "identity-v1 did not recover the original file key")
    check(not run(binary, "identity-v1", [("add-identity " + identity,),
                  ("recipient-stanza 0 unrelated", b"ignored")], timeout),
          "an unrelated stanza was not ignored")
