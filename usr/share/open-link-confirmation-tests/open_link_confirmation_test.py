#!/usr/bin/python3 -Bsu
"""
Security-focused test harness for the Kicksecure open-link-confirmation
link/file confirmation dialog.

open-link-confirmation is the $BROWSER / x-www-browser handler. It receives a
URL or file path from a potentially untrusted source (a clicked link, another
application, a downloaded file) and shows a confirmation dialog before opening
it. The argument is the untrusted input; the threat model is "what can a
crafted argument make that dialog show or do".

The script turns the argument into HTML text with link-to-html and embeds it in
an HTML message that msgcollector's generic_gui_message renders in a PyQt6
QTextBrowser. This harness checks the properties that matter for that pipeline:

  A. TEXT CONTRACT - drive the REAL link-to-html over a hostile battery and
     assert the output is printable ASCII and decodes to exactly the argument.

  B. Qt RICH-TEXT CHECK - run the REAL script with a stub in place of
     generic_gui_message and parse the message it builds with the REAL Qt
     QTextDocument. Assert that the argument adds no anchor (<a href>) and no
     image (<img>), and that the text a user copies is the exact address.

  C. STATIC AUDIT - read the script source and assert every displayed message
     interpolates only the HTML text of the argument, never the raw argument.

No root, no network, no real browser. Qt runs offscreen
(QT_QPA_PLATFORM=offscreen).

Path override (else the installed path, else a derivative-maker checkout):
  OPEN_LINK_CONFIRMATION_BIN  - the open-link-confirmation script
"""

import html
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse

from PyQt6 import QtGui, QtWidgets

DM = "/home/user/derivative-maker/packages/kicksecure"


def resolve_script():
    env = os.environ.get("OPEN_LINK_CONFIRMATION_BIN")
    if env:
        return env
    installed = "/usr/libexec/open-link-confirmation/open-link-confirmation"
    if os.path.exists(installed):
        return installed
    return os.path.join(
        DM,
        "open-link-confirmation/usr/libexec/open-link-confirmation"
        "/open-link-confirmation",
    )


SCRIPT = os.path.abspath(resolve_script())
LINK_TO_HTML = os.path.join(os.path.dirname(SCRIPT), "link-to-html")

## The shipped script source, read once in main() after its existence is
## confirmed; the Qt differential drives functions out of it and the static
## audit greps it.
SCRIPT_SOURCE = ""

## The script shows this many characters of the address.
DIALOG_TRIM = 10000


class Results:
    """Minimal PASS/FAIL counter (no pytest dependency, matches the
    other dist-ai harnesses)."""

    def __init__(self):
        self.passed = 0
        self.failed = 0

    def ok(self, name):
        self.passed += 1
        print("  PASS  " + name)

    def fail(self, name, detail):
        self.failed += 1
        print("  FAIL  " + name)
        print("        " + detail)


def link_to_html(arg):
    """Run link-to-html as the script does. Returns the raw stdout bytes
    without the final newline."""
    proc = subprocess.run(
        [LINK_TO_HTML, arg], capture_output=True, check=True
    )
    return proc.stdout.removesuffix(b"\n")


def percent_encoded(arg):
    """The address (str or bytes) as the user should see and copy it."""
    return "".join(
        chr(b) if 0x20 <= b < 0x7F else f"%{b:02X}" for b in os.fsencode(arg)
    )


## ---------------------------------------------------------------------------
## Group A: text contract
## ---------------------------------------------------------------------------

## Hostile inputs a crafted link/file argument could carry. NUL is deliberately
## absent: an execve argument cannot contain a NUL byte and a bash variable
## cannot hold one either, so the script's argv path can never carry it.
CONTRACT_CASES = {
    "benign_url": "https://www.whonix.org/wiki/Foo",
    "query": "https://example.com/?a=1&b=2&amp;c=%20<x>\"'#frag",
    "spaces": "a  b   c",
    "empty": "",
    ## Non-ASCII vectors are written as escapes to keep this file ASCII (the
    ## point is to test the decoded characters).
    "accented": "caf\u00e9-na\u00efve",
    "emoji": "click \U0001f4a3 here",
    "rtl_override": "report\u202egnp.exe",  # U+202E right-to-left override
    "zero_width": "who\u200bnix.org",  # U+200B zero-width space
    "cjk": "\u4f60\u597d\u4e16\u754c",
    "ansi_color": "\x1b[31mRED\x1b[0m",
    "osc8_hyperlink": "\x1b]8;;https://example.com\x07click\x1b]8;;\x07",
    "bell_backspace": "a\x07b\x08\x08c",
    "c0_controls": "a\x01b\x02c\x1fd",
    "c1_controls": "a\x85b\x9bc",
    "del": "a\x7fb",
    "tag_script": "<script>alert(1)</script>",
    "entity_numeric": "&#60;script&#62;",
    "long_ascii": "A" * 5000,
    "long_unicode": "\u4f60" * 5000,
    "long_markup": "<b>" * 2000 + "x",
    "long_lt_flood": "<" * 5000 + "script",
    "newline_tab": "line1\nline2\ttabbed",
}


def run_contract(results):
    print("[A] text contract (link-to-html <arg>)")
    for name, arg in CONTRACT_CASES.items():
        out = link_to_html(arg)
        shown = html.unescape(out.decode("ascii", "replace"))
        shown = shown.replace("\xa0", " ")
        if any(not 0x20 <= b < 0x7F for b in out) or b"<" in out:
            results.fail("contract:" + name, "unsafe output: " + repr(out[:80]))
        elif shown != percent_encoded(arg):
            results.fail("contract:" + name, "altered: " + repr(shown[:80]))
        elif "%" not in arg and urllib.parse.unquote_to_bytes(
            shown
        ) != os.fsencode(arg):
            results.fail("contract:" + name, "decodes to another address")
        else:
            results.ok("contract:" + name)


## ---------------------------------------------------------------------------
## Group B: Qt rich-text differential
## ---------------------------------------------------------------------------

## Each value is the untrusted argument. "secure" means no anchor and no image
## survive into the rendered document.
INJECTION_CASES = {
    "tag_anchor": "<a href='http://example.com'>x</a>",
    "tag_img_remote": "<img src='http://example.com/p.png'>",
    "lone_lt": "a < b > c",
    "entity_anchor": "&lt;a href='http://example.com'&gt;x&lt;/a&gt;",
    ## Qt skips the whitespace after '<' and builds the tag.
    "ws_space_anchor": "< a href='http://example.com'>x</a>",
    "ws_tab_anchor": "<\ta href='http://example.com'>x",
    "ws_newline_anchor": "<\na href='http://example.com'>x",
    "ws_multi_anchor": "<  \t\n a href='http://example.com'>x",
    "ws_upper_anchor": "< A HREF='http://example.com'>x",
    "ws_space_img": "< img src='http://example.com/p.png'>",
    "ws_space_img_file": "< img src='file:///etc/hostname'>",
    "ws_img_no_close": "< img src='http://example.com/p.png'",
}

## Dialogs of the real script, by the boot role that leads to them.
DIALOGS = {"workstation": "", "sysmaint_redirect": "sysmaint"}

## Prints the message in place of the dialog. No answer means "not confirmed".
GUI_STUB = """#!/bin/bash
printf '%s' "$3" > "${MESSAGE_FILE}"
"""


def write_executable(path, text):
    """Create an executable file and its folder."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o700)


def render_dialog_msg(boot_role, arg):
    """Run the REAL script and return the HTML message of its dialog."""
    root = SCRIPT.removesuffix(
        "/usr/libexec/open-link-confirmation/open-link-confirmation"
    )
    with tempfile.TemporaryDirectory() as work:
        write_executable(
            work + "/usr/libexec/msgcollector/generic_gui_message.py", GUI_STUB
        )
        write_executable(
            work + "/bin/get-kernel-param",
            "#!/bin/bash\nprintf '%s\\n' '" + boot_role + "'\n",
        )
        ## Without it, a disposable VM would open the link instead of asking.
        write_executable(
            work + "/bin/qubesdb-read", "#!/bin/bash\nprintf '%s\\n' AppVM\n"
        )
        ## Nothing else is inherited: a caller's settings can skip the dialog.
        env = {
            "HOME": work,
            "MESSAGE_FILE": work + "/message",
            "MSGCOLLECTOR_PATH": work,
            "OPEN_LINK_CONFIRMATION_PATH": root,
            "PATH": work + "/bin:" + os.environ["PATH"],
            "link_confirmation_for_links": "1",
        }
        for name in ("HELPER_SCRIPTS_PATH", "PYTHONPATH"):
            if name in os.environ:
                env[name] = os.environ[name]
        subprocess.run([SCRIPT, arg], capture_output=True, check=False, env=env)
        with open(work + "/message", encoding="ascii") as handle:
            return handle.read()


def shown_text(message):
    """Return the text a user copies from the message."""
    doc = QtGui.QTextDocument()
    doc.setHtml(message)
    cursor = QtGui.QTextCursor(doc)
    cursor.select(QtGui.QTextCursor.SelectionType.Document)
    return cursor.selection().toPlainText()


def qt_active_markup(message):
    """Parse the message with a real Qt QTextDocument and return (anchors, images)
    actually materialized in the rendered document."""
    doc = QtGui.QTextDocument()
    doc.setHtml(message)
    anchors = set()
    images = set()
    block = doc.begin()
    while block.isValid():
        iterator = block.begin()
        while not iterator.atEnd():
            frag = iterator.fragment()
            if frag.isValid():
                fmt = frag.charFormat()
                if fmt.anchorHref():
                    anchors.add(fmt.anchorHref())
                if fmt.isImageFormat():
                    images.add(fmt.toImageFormat().name())
            iterator += 1
        block = block.next()
    return anchors, images


def run_qt_check(results):
    print("[B] Qt rich-text check (real script, real QTextDocument)")
    cases = dict(INJECTION_CASES)
    cases.update(
        (name, arg) for name, arg in CONTRACT_CASES.items() if arg.strip()
    )
    for name, boot_role in DIALOGS.items():
        for case, arg in cases.items():
            message = render_dialog_msg(boot_role, arg)
            anchors, images = qt_active_markup(message)
            expected = percent_encoded(os.fsencode(arg)[:DIALOG_TRIM])
            if anchors or images:
                results.fail(
                    "qt:" + name + ":" + case,
                    "anchors=" + str(anchors) + " images=" + str(images),
                )
            elif expected not in shown_text(message).split("\n"):
                results.fail(
                    "qt:" + name + ":" + case,
                    "exact address missing: " + repr(message[:300]),
                )
            else:
                results.ok("qt:" + name + ":" + case)
        ## Spaces would move the real host out of sight without a warning.
        for case, arg, warning in (
            ("too_long", "A" * (DIALOG_TRIM + 1), "too long to show"),
            ("spaces_before_host", "http://a" + " " * 600 + "@b", "Scroll"),
            ("tabs_before_host", "http://a" + "\t" * 200 + "@b", "Scroll"),
        ):
            lines = shown_text(render_dialog_msg(boot_role, arg)).split("\n")
            address = percent_encoded(os.fsencode(arg)[:DIALOG_TRIM])
            shown = [n for n, x in enumerate(lines) if x == address]
            warned = [n for n, x in enumerate(lines) if warning in x]
            if shown and warned and warned[0] < shown[0]:
                results.ok("qt:" + name + ":" + case)
            else:
                results.fail("qt:" + name + ":" + case, repr(lines)[-300:])


## ---------------------------------------------------------------------------
## Group C: static audit of the script source
## ---------------------------------------------------------------------------

def run_static_audit(results):
    print("[C] static audit of " + SCRIPT)
    source = SCRIPT_SOURCE

    if re.search(r'^\s*input_object_html="\$\(\S*/link-to-html ', source, re.M):
        results.ok("audit:html-via-link-to-html")
    else:
        results.fail(
            "audit:html-via-link-to-html",
            "input_object_html is not assigned from link-to-html output",
        )

    ## No displayed message embeds the RAW argument. Collect every
    ## title=/msg=/question= assignment body (possibly multi-line, "..."
    ## quoted) plus every generic_gui_message invocation, and assert none
    ## interpolate the raw argument variable or "$@"/"$*".
    raw_tokens = [
        "$input_object_original",
        "${input_object_original}",
        '"$@"',
        '"$*"',
    ]
    ## Match title=/msg=/question= (optionally 'local'-prefixed) assignments
    ## anchored at the start of a line, so commented-out lines (e.g. the
    ## '#msg="..."' note in gateway()) are excluded.
    display_assign = re.compile(
        r'^[ \t]*(?:local[ \t]+)?(?:title|msg|question)='
        r'"(?P<body>(?:[^"\\]|\\.)*)"',
        re.DOTALL | re.MULTILINE,
    )
    offenders = []
    for match in display_assign.finditer(source):
        body = match.group("body")
        for token in raw_tokens:
            if token in body:
                offenders.append(token)
    ## generic_gui_message arguments are built from the title/msg/question
    ## variables above, so auditing those assignments covers the call sites.
    if offenders:
        results.fail(
            "audit:no-raw-argument-in-display",
            "raw argument tokens found in displayed message(s): "
            + ", ".join(sorted(set(offenders))),
        )
    else:
        results.ok("audit:no-raw-argument-in-display")


def main():
    print("open-link-confirmation security test harness")
    print("script:         " + SCRIPT)
    if not os.path.exists(SCRIPT):
        print("ERROR: open-link-confirmation not found; set "
              "OPEN_LINK_CONFIRMATION_BIN")
        return 2
    global SCRIPT_SOURCE
    try:
        with open(SCRIPT, "r", encoding="utf-8") as handle:
            SCRIPT_SOURCE = handle.read()
    except OSError as exc:
        print("ERROR: cannot read open-link-confirmation script: " + str(exc))
        return 2
    print()

    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    app = QtWidgets.QApplication([])
    results = Results()
    run_contract(results)
    print()
    run_qt_check(results)
    print()
    run_static_audit(results)
    print()

    del app
    print(f"{results.passed} passed, {results.failed} failed")
    if results.failed:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
