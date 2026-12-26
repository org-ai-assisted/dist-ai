# open-link-confirmation tests

Security and unit tests for the Kicksecure
[open-link-confirmation](https://github.com/Kicksecure/open-link-confirmation)
link/file confirmation dialog.

## What it tests

`open-link-confirmation` is the `$BROWSER` / `x-www-browser` handler. It
receives a URL or file path from a potentially untrusted source (a clicked
link, another application, a downloaded file) and shows a confirmation dialog
before opening it. The argument is the untrusted input; the threat model is
"what can a crafted argument make that dialog show or do".

The argument is turned into HTML text by `link-to-html` and embedded in an HTML
message that msgcollector's `generic_gui_message` renders in a PyQt6
`QTextBrowser`. The suite covers that whole pipeline:

- **[A] Text contract** - drives the real `link-to-html` over a hostile battery
  (Unicode, RTL override, zero-width, terminal sequences, control bytes,
  oversized inputs, markup) and asserts the output is printable ASCII and
  decodes to exactly the argument.
- **[B] Qt rich-text check** - runs the real script with a stub in place of the
  dialog and parses its message with the real Qt `QTextDocument`. The argument
  must add no anchor or image, and the copied text must be the exact address.
- **[C] Static audit** - asserts every displayed message interpolates only the
  HTML text of the argument, never the raw argument.
- **[D] Env-over-config precedence** (`env_override_test.sh`) - extracts the
  real `source_config()`, sandboxes its config directories, and asserts the
  on-disk `/etc/open_link_confirm.d/*.conf` files are the baseline while a
  value provided via the environment wins over them.

No root, no network, no real browser. Qt runs offscreen
(`QT_QPA_PLATFORM=offscreen`).

## Running

    open-link-confirmation-tests

From a checkout, or to test specific components:

    OPEN_LINK_CONFIRMATION_BIN=/path/to/open-link-confirmation \
    HELPER_SCRIPTS_PATH=/path/to/helper-scripts \
    ./usr/bin/open-link-confirmation-tests
