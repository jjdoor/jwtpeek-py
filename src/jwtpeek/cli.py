"""jwtpeek command-line interface. Decodes JWTs; never verifies signatures."""

import json
import os
import sys
from datetime import datetime, timezone

from . import core
from .core import now_ms

VERSION = "0.1.0"

# ---- tiny color helpers (no dep) ----
# Honor --no-color at import time so the help text matches, mirroring the Node port.
_COLOR = (
    sys.stdout.isatty()
    and not os.environ.get("NO_COLOR")
    and "--no-color" not in sys.argv
)


def _c(code, s):
    return f"\x1b[{code}m{s}\x1b[0m" if _COLOR else s


def red(s): return _c("31", s)
def green(s): return _c("32", s)
def yellow(s): return _c("33", s)
def dim(s): return _c("2", s)
def bold(s): return _c("1", s)
def cyan(s): return _c("36", s)


HELP = f"""{bold('jwtpeek')} — decode & inspect a JWT in your terminal. Decodes only, never verifies.

{bold('Usage')}
  jwtpeek <token>            Decode a token and show header, payload & expiry
  jwtpeek <token> --json     Machine-readable {{header, payload, signature, ...}}
  jwtpeek <token> --header   Print only the decoded header (JSON)
  jwtpeek <token> --payload  Print only the decoded payload (JSON)
  pbpaste | jwtpeek          Read the token from stdin (pipe)
  echo "$AUTH" | jwtpeek     "Bearer "/"Authorization:" prefixes are stripped

{bold('Options')}
  --json        Full structure as JSON (stdout stays pure; notes go to stderr)
  --header      Only the header object
  --payload     Only the payload object
  --no-color    Disable ANSI colors
  -v, --version
  -h, --help

{bold('Exit')}  0 valid (or no exp) · 1 expired · 2 decode error
"""


def fail(msg):
    sys.stderr.write(red(f"jwtpeek: {msg}\n"))
    return 2


def iso_utc(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def indent_json(obj):
    dumped = json.dumps(obj, indent=2, ensure_ascii=False)
    return "\n".join("  " + line for line in dumped.split("\n"))


def claim_verdict(key, ms, exp, now):
    if key == "exp":
        if exp["expired"]:
            return red(f"EXPIRED {core.format_duration(now - ms)} ago")
        return green(f"expires in {core.format_duration(ms - now)}")
    if key == "nbf":
        if now < ms:
            return yellow(f"not valid for {core.format_duration(ms - now)}")
        return dim(f"valid since {core.format_duration(now - ms)} ago")
    if ms <= now:
        return dim(f"{core.format_duration(now - ms)} ago")
    return dim(f"in {core.format_duration(ms - now)}")


def print_human(decoded, exp, now):
    out = [bold("Header"), indent_json(decoded["header"]), "",
           bold("Payload"), indent_json(decoded["payload"])]
    rows = []
    for key, label in core.TIME_CLAIMS:
        if key not in decoded["payload"]:
            continue
        ms = core.normalize_epoch_ms(decoded["payload"][key])
        if ms is None:
            continue
        rows.append((key, label, ms))
    if rows:
        out += ["", bold("Claims")]
        w = max(len(label) for _, label, _ in rows)
        for key, label, ms in rows:
            out.append(f"  {cyan(label.ljust(w))}  {dim(iso_utc(ms))}  {claim_verdict(key, ms, exp, now)}")
    sys.stdout.write("\n".join(out) + "\n")


def _read_stdin():
    try:
        return sys.stdin.read()
    except Exception:
        return ""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "-h" in argv or "--help" in argv:
        sys.stdout.write(HELP)
        return 0
    if "-v" in argv or "--version" in argv:
        sys.stdout.write(VERSION + "\n")
        return 0
    if not argv and sys.stdin.isatty():
        sys.stdout.write(HELP)
        return 0

    flags = {a for a in argv if a.startswith("-")}
    positional = [a for a in argv if not a.startswith("-")]

    raw = positional[0] if positional else None
    if not raw:
        if sys.stdin.isatty():
            return fail("no token given (pass it as an argument or pipe it in)")
        raw = _read_stdin()
    token = core.strip_token(raw)
    if not token:
        return fail("no token given (pass it as an argument or pipe it in)")

    try:
        decoded = core.decode_jwt(token)
    except Exception as e:
        return fail(str(e))

    now = now_ms()
    exp = core.evaluate_expiry(decoded["payload"], now)

    if "--header" in flags:
        sys.stdout.write(json.dumps(decoded["header"], indent=2, ensure_ascii=False) + "\n")
    elif "--payload" in flags:
        sys.stdout.write(json.dumps(decoded["payload"], indent=2, ensure_ascii=False) + "\n")
    elif "--json" in flags:
        sys.stdout.write(json.dumps({
            "header": decoded["header"],
            "payload": decoded["payload"],
            "signature": decoded["signature"],
            "expired": exp["expired"],
            "notYetValid": exp["notYetValid"],
        }, indent=2, ensure_ascii=False) + "\n")
    else:
        print_human(decoded, exp, now)

    # Safety note always to stderr so it never pollutes stdout / pipes.
    sys.stderr.write(dim("note: signature NOT verified — jwtpeek decodes only\n"))
    if exp["notYetValid"]:
        sys.stderr.write(yellow("warning: token is not valid yet (nbf is in the future)\n"))

    return 1 if exp["expired"] else 0
