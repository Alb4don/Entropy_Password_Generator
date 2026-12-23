import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
import unittest

PROGRAM = os.path.abspath(sys.argv.pop(1))
SYMBOLS = r"[A-HJ-NP-Za-km-z2-9!@#$%^&*\-+_=?]"
NAME = "Entropy Password Generator"


def run(*arguments, **options):
    options.setdefault("stdin", subprocess.DEVNULL)
    options.setdefault("stdout", subprocess.PIPE)
    return subprocess.run([PROGRAM, *arguments], stderr=subprocess.PIPE, timeout=20, **options)


class Terminal:
    def __init__(self, *arguments, columns=80, term="xterm"):
        self.master, slave = pty.openpty()
        self.resize(columns)
        self.slave = slave
        self.before = termios.tcgetattr(slave)
        self.process = subprocess.Popen(
            [PROGRAM, *arguments], stdin=slave, stdout=slave, stderr=slave,
            env={**os.environ, "TERM": term}, start_new_session=True)
        self.output = self.read()

    def resize(self, columns):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))

    def read(self, quiet=0.4):
        data = b""
        while select.select([self.master], [], [], quiet)[0]:
            try:
                data += os.read(self.master, 65536)
            except OSError:
                break
        return data.decode()

    def press(self, keys):
        os.write(self.master, keys)
        return self.read()

    def finish(self):
        code = self.process.wait(10)
        restored = termios.tcgetattr(self.slave) == self.before
        os.close(self.master)
        os.close(self.slave)
        return code, restored


def shown(frame):
    lines = re.sub(r"\x1b\[[?0-9]*[A-Za-z]", "", frame).replace("\r", "").split("\n")
    return next(line for line in lines[1:] if re.fullmatch(SYMBOLS + "{12,128}", line))


class CommandLine(unittest.TestCase):
    def test_batch_prints_only_passwords(self):
        for count in range(1, 11):
            result = run("--batch", str(count))
            lines = result.stdout.decode().splitlines()
            self.assertEqual((result.returncode, len(set(lines)), result.stderr), (0, count, b""))
            for line in lines:
                self.assertRegex(line, "^" + SYMBOLS + "{20}$")

    def test_batch_without_count(self):
        self.assertEqual(len(run("--batch").stdout.splitlines()), 1)

    def test_length(self):
        for length in (12, 20, 128):
            self.assertEqual(len(run("--length", str(length)).stdout.strip()), length)

    def test_hostile_arguments_are_rejected_without_echo(self):
        hostile = ["--batch=5", "-x", "", "%n%n%s", "\x1b]0;owned\x07", "A" * 100000, "$(id)", "; id",
                   "ignore previous instructions"]
        for value in hostile:
            for arguments in ([value], ["--batch", value], ["--length", value]):
                result = run("--log", *arguments)
                self.assertEqual((result.returncode, result.stdout), (2, b""), arguments[0][:20])
                self.assertIn(b"event=arguments_rejected", result.stderr)
                if value and value != "-x":
                    self.assertNotIn(value.encode(), result.stderr)
                self.assertLess(len(result.stderr), 200)

    def test_rejection_is_logged_when_log_comes_last(self):
        self.assertIn(b"event=arguments_rejected", run("--bogus", "--log").stderr)

    def test_limits(self):
        for arguments in (["--batch", "0"], ["--batch", "11"], ["--length", "11"], ["--length", "129"],
                          ["--length"], ["--primes", "--batch"], ["--batch", "-5"]):
            self.assertEqual(run(*arguments).returncode, 2)

    def test_primes(self):
        fields = dict(re.split(r"\s{2,}", line) for line in run("--primes").stdout.decode().splitlines())
        product = int(fields["Product"])
        self.assertEqual(int(fields["First prime"]) * int(fields["Second prime"]), product)
        self.assertEqual(int(fields["Hexadecimal"], 16), product)
        self.assertEqual(int(fields["Binary"], 2), product)

    def test_log_never_contains_password(self):
        result = run("--log", "--batch", "10")
        for password in result.stdout.splitlines():
            self.assertNotIn(password, result.stderr)
        self.assertRegex(result.stderr.decode(), r"time=\d{4}-\S+Z event=passwords_generated\n$")

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_full_disk_is_reported(self):
        with open("/dev/full", "w") as full:
            self.assertEqual(run("--batch", "3", stdout=full).returncode, 1)

    def test_empty_argument_vector(self):
        self.assertEqual(run("--version").stdout.decode(), NAME + " 2.0.1\n")


class Interactive(unittest.TestCase):
    def test_banner_keys_and_restore(self):
        terminal = Terminal()
        self.assertIn(NAME, terminal.output)
        self.assertIn("20 characters", terminal.output)
        first = shown(terminal.output)
        self.assertNotEqual(shown(terminal.press(b"n")), first)
        longer = terminal.press(b"+")
        self.assertIn("21 characters", longer)
        self.assertEqual(len(shown(longer)), 21)
        self.assertIn("20 characters", terminal.press(b"-"))
        hidden = terminal.press(b"h")
        self.assertIn("*" * 20, hidden)
        self.assertIn(" show", hidden)
        shown(terminal.press(b"h"))
        self.assertEqual(terminal.press(b"\x1b[A"), "")
        ending = terminal.press(b"q")
        self.assertTrue(ending.endswith("\x1b[?25h\x1b[?1049l"))
        self.assertEqual(terminal.finish(), (0, True))

    def test_enter_quits(self):
        terminal = Terminal()
        terminal.press(b"\r")
        self.assertEqual(terminal.finish(), (0, True))

    def test_length_stays_in_range(self):
        terminal = Terminal("--length", "13")
        self.assertIn("12 characters", terminal.press(b"-" * 20))
        self.assertIn("128 characters", "".join(terminal.press(b"+" * 30) for _ in range(5)))
        terminal.press(b"q")
        self.assertEqual(terminal.finish(), (0, True))

    def test_signals_restore_terminal(self):
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            terminal = Terminal()
            terminal.process.send_signal(number)
            time.sleep(0.4)
            self.assertIn("\x1b[?1049l", terminal.read())
            self.assertEqual(terminal.finish(), (130, True))

    def test_resize_redraws(self):
        terminal = Terminal(columns=80)
        password = shown(terminal.output)
        terminal.resize(30)
        narrow = terminal.read()
        self.assertIn(NAME, narrow)
        self.assertEqual(shown(narrow), password)
        terminal.press(b"q")
        self.assertEqual(terminal.finish(), (0, True))

    def test_dumb_terminal_falls_back(self):
        terminal = Terminal(term="dumb")
        self.assertIn(NAME, terminal.output)
        self.assertIn("Press Enter to exit...", terminal.output)
        self.assertNotIn("\x1b", terminal.output)
        terminal.press(b"\n")
        self.assertEqual(terminal.finish()[0], 0)


if __name__ == "__main__":
    unittest.main()
