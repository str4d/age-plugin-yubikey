"""Device selection, slot occupancy and CLI generation for the hardware suite."""
import re
import subprocess

from yubikey_protocol import check

KEY_DELETE_VERSION = (5, 7, 0)


def ykman(args, timeout):
    return subprocess.run(["ykman", *args], stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=timeout, start_new_session=True)


def preflight_device(serial, timeout):
    devices = ykman(["list", "--serials"], timeout)
    check(devices.returncode == 0 and devices.stdout.split() == [serial.encode()],
          "attach ONLY the dedicated YubiKey with the selected serial")
    info = ykman(["-d", serial, "piv", "info"], timeout)
    text = info.stdout.decode("utf-8")
    check(info.returncode == 0
          and re.search(r"(?m)^Management key algorithm:[ \t]+(?:TDES|AES128|AES192|AES256)$", text)
          and "Management key is stored on the YubiKey, protected by PIN." in text
          and "Using default Management key!" not in text and "Using default PIN!" not in text,
          "prepare a non-default PIV PIN and a non-default PIN-protected TDES or AES management key first")
    tries = re.search(r"(?m)^PIN tries remaining:[ \t]+(\d+)(?:/(\d+)| or more)?$", text)
    check(tries and int(tries[1]) >= 2 and (tries[2] is None or tries[1] == tries[2]),
          "insufficient PIN retries or incomplete PIN retry count")
    version = re.search(r"(?m)^PIV version:[ \t]+(\d+)\.(\d+)\.(\d+)$", text)
    check(version, "cannot determine PIV firmware version")
    return tuple(map(int, version.groups()))


def slot_data_oid(slot):
    check(1 <= slot <= 20, "invalid retired slot")
    # C2SP uses the PIV slot identifier (82..95 hex), not the CLI number (1..20).
    return f"{0x5FA100 | (0x81 + slot):06X}"


def read_slot_data(serial, slot, timeout):
    oid = slot_data_oid(slot)
    result = ykman(["-d", serial, "piv", "objects", "export", oid, "-"], timeout)
    if result.returncode == 0:
        return result.stdout
    if result.returncode == 1 and not result.stdout and result.stderr.strip() == b"ERROR: No data found.":
        return None
    check(False, f"cannot read data object for slot {slot}")


def has_certificate_object(serial, slot, timeout):
    check(1 <= slot <= 20, "invalid retired slot")
    oid = f"{0x5FC10C + slot:06X}"
    result = ykman(["-d", serial, "piv", "objects", "export", oid, "-"], timeout)
    if result.returncode == 0:
        return True
    check(result.returncode == 1 and not result.stdout and result.stderr.strip() == b"ERROR: No data found.",
          f"cannot determine certificate occupancy of slot {slot}")
    return False


def preflight(serial, slots, timeout, version):
    for slot in slots:
        # Any extant disposable-slot object is foreign/unknown until explicitly
        # adopted by a successful generation; never overwrite it implicitly.
        check(read_slot_data(serial, slot, timeout) is None,
              f"slot {slot} has a data object; refusing to use it")
        check(not has_certificate_object(serial, slot, timeout),
              f"slot {slot} has a certificate object; refusing to use it")
        if version >= KEY_DELETE_VERSION:
            hex_slot = f"{0x81 + slot:02X}"
            result = ykman(["-d", serial, "piv", "keys", "info", hex_slot], timeout)
            absent = f"ERROR: No key stored in slot {hex_slot} (RETIRED{slot}).".encode()
            check(result.returncode == 1 and not result.stdout and result.stderr.strip() == absent,
                  f"cannot prove private key absence in slot {slot}")


def first_free_slot(serial, allowed, timeout, version):
    for slot in range(1, max(allowed) + 1):
        if not has_certificate_object(serial, slot, timeout):
            if slot not in allowed:
                return None
            preflight(serial, [slot], timeout, version)
            return slot
        cert = ykman(["-d", serial, "piv", "certificates", "export", f"{0x81 + slot:02X}", "-"], timeout)
        if cert.returncode or not cert.stdout.startswith(b"-----BEGIN CERTIFICATE-----"):
            return None
    return None


def generate(binary, serial, slot, name, pin_policy, touch_policy, pin, timeout, *,
             version, replace_test_key=False, first_free=False, identity_type=None):
    import pexpect
    if first_free:
        check(not replace_test_key and first_free_slot(serial, [slot], timeout, version) == slot,
              "first available slot changed; refusing implicit selection")
    elif not replace_test_key:
        preflight(serial, [slot], timeout, version)
    args = ["--generate", "--serial", serial, "--name", name]
    if pin_policy is not None:
        args += ["--pin-policy", pin_policy]
    if touch_policy is not None:
        args += ["--touch-policy", touch_policy]
    if not first_free:
        args += ["--slot", str(slot)]
    if identity_type is not None:
        args += ['--type', identity_type]
    if replace_test_key:
        args.append("--force")
    child = pexpect.spawn(str(binary), args, encoding="utf-8", timeout=timeout,
                          dimensions=(40, 240), echo=False)
    try:
        prompt = "Enter PIN for YubiKey with serial " + serial
        stage = 'waiting for the management PIN prompt'
        child.expect_exact(prompt + " (default is 123456):")
        child.sendline(pin)
        stage = 'after the management PIN'
        if pin_policy == "always" and identity_type == "tag":
            stage = 'waiting for the certificate-signing PIN prompt'
            child.expect_exact(prompt + ":")
            child.sendline(pin)
            stage = 'after the certificate-signing PIN'
        child.expect(pexpect.EOF)
        output = child.before
        child.close()
        status = f'signal {child.signalstatus}' if child.signalstatus else f'exit {child.exitstatus}'
        check(child.exitstatus == 0, f'generation failed in slot {slot} ({stage}; {status})')
        return output.replace("\r", "")
    except (pexpect.EOF, pexpect.TIMEOUT) as error:
        reason = 'timed out' if isinstance(error, pexpect.TIMEOUT) else 'unexpected EOF'
        raise AssertionError(f'generation in slot {slot}: {reason} {stage}; no PIN retry attempted') from None
    finally:
        child.close(force=True)
