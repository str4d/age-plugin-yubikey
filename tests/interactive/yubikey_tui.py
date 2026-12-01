"""Drive dialoguer through a controlling terminal. Never print a PTY transcript."""
from contextlib import contextmanager
from pathlib import Path
import re
from tempfile import TemporaryDirectory

import pexpect

from yubikey_protocol import check
from yubikey_provision import preflight


@contextmanager
def wizard(binary, directory, timeout, args=()):
    p = pexpect.spawn(str(binary), list(args), cwd=str(directory), encoding="utf-8",
                      timeout=timeout, dimensions=(48, 240), echo=False)
    try:
        yield p
        p.expect(pexpect.EOF)
        p.close()
        check(p.exitstatus == 0, "setup wizard exited unsuccessfully")
    except (pexpect.TIMEOUT, pexpect.EOF):
        raise AssertionError("unexpected setup wizard dialogue; aborting") from None
    finally:
        p.close(force=True)


def highlighted(p, label):
    # SimpleTheme uses `> ` for the selected row; don't choose merely because the
    # correct item happens to appear *somewhere* in the rendered menu.
    p.expect(r"> " + re.escape(label))


def choose_slot(p, serial, slot, label):
    p.expect(r"> [^\r\n]*\(Serial: " + re.escape(serial) + r"\)")
    p.send("\r")
    highlighted(p, "Slot 1 (")
    for index in range(2, slot + 1):
        p.send("j")  # Dialoguer Down; wait for each redraw before sending the next key.
        highlighted(p, f"Slot {index} (")
    p.expect_exact(label)
    p.send("\r")


def exercise_tui(binary, serial, slot, name, stub, recipient, timeout):
    with TemporaryDirectory() as tmp:
        out = Path(tmp) / "identity.txt"
        with wizard(binary, tmp, timeout) as p:
            p.expect_exact("Select a YubiKey")
            p.send("q")
        check(not out.exists(), "cancelled wizard produced an identity")
        # Create, decline replacement, then approve replacement (only inside our temp dir).
        for action in ("create", "n", "y"):
            if action == "n":
                out.write_text("sentinel", encoding="utf-8")
            with wizard(binary, tmp, timeout) as p:
                choose_slot(p, serial, slot, f"{name}, created:")
                p.expect_exact(f"Use existing identity in slot {slot}?")
                p.send("y")
                p.expect_exact("File name to write this identity to")
                p.send("identity.txt\r")
                if action != "create":
                    p.expect_exact("File exists. Overwrite it?")
                    p.send(action)
            text = out.read_text(encoding="utf-8")
            if action == "n":
                check(text == "sentinel", "wizard overwrote file without permission")
            else:
                check(stub in text.splitlines() and recipient in text, "wizard wrote a different identity")


def generate_tui(binary, serial, slot, name, pin_policy, touch_policy, pin, timeout, version):
    # Set menu defaults through supported options, then verify the selected values before accepting.
    preflight(serial, [slot], timeout, version)
    args = ["--type", "tagpq", "--pin-policy", pin_policy, "--touch-policy", touch_policy]
    with TemporaryDirectory() as tmp:
        with wizard(binary, tmp, timeout, args) as p:
            choose_slot(p, serial, slot, "Empty)")
            p.expect_exact("Select the identity type")
            highlighted(p, "tagpq\r\n")
            p.send("\r")
            p.expect_exact("Name this identity")
            p.send(name + "\r")
            for prompt, value in [("Select a PIN policy", pin_policy), ("Select a touch policy", touch_policy)]:
                p.expect_exact(prompt)
                highlighted(p, value.capitalize() + " ")
                p.send("\r")
            p.expect_exact(f"Generate new identity in slot {slot}?")
            p.send("y")
            prompt = f"Enter PIN for YubiKey with serial {serial}"
            p.expect_exact(prompt + " (default is 123456):")
            p.sendline(pin)
            filename_prompt = "File name to write this identity to"
            if p.expect_exact([filename_prompt, prompt + ":"]) == 1:
                check(pin_policy == "always", "unexpected second PIN request")
                p.sendline(pin)
                p.expect_exact(filename_prompt)
            p.send("identity.txt\r")
        return (Path(tmp) / "identity.txt").read_text(encoding="utf-8")
