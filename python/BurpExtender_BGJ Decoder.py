# Burp Suite Extension: BGJ Decoder
# Language: Python (Jython)
# Load via: Extender > Extensions > Add > Extension Type: Python

"""
BGJ Decoder
Burp Suite extension (Jython).

Decodes BGJ (base64 > gzip decompress > JSON)  `result` field from server responses.
"""

import json

# ---------------------------------------------------------------------------
# Cross-runtime imports: prefer Java (Jython/Burp) -> fallback to Python 3
# ---------------------------------------------------------------------------
try:
    from java.util import Base64 as JavaBase64
    from java.util.zip import GZIPInputStream, GZIPOutputStream
    from java.io import ByteArrayInputStream, ByteArrayOutputStream
    from java.lang import String as JavaString
    from jarray import zeros as _jzeros
    _RUNTIME = "jython"
except ImportError:
    import base64 as _py_base64
    import gzip as _py_gzip
    from io import BytesIO as _BytesIO
    _RUNTIME = "python"


# ---------------------------------------------------------------------------
# Core: decode
# ---------------------------------------------------------------------------

def decode_result(b64_value):
    """base64 string  ->  gzip decompress  ->  UTF-8 plaintext."""
    b64_value = b64_value.strip().replace("\n", "").replace("\r", "").replace(" ", "")
    if _RUNTIME == "jython":
        raw = JavaBase64.getMimeDecoder().decode(JavaString(b64_value))
        bais = ByteArrayInputStream(raw)
        gis = GZIPInputStream(bais)
        baos = ByteArrayOutputStream()
        buf = _jzeros(4096, 'b')  # proper Java byte[] via jarray
        while True:
            n = gis.read(buf)
            if n == -1:
                break
            baos.write(buf, 0, n)
        gis.close()
        return baos.toString("UTF-8")
    else:
        raw = _py_base64.b64decode(b64_value)
        return _py_gzip.decompress(raw).decode("utf-8")


# ---------------------------------------------------------------------------
# Burp extension UI  (only loaded when running inside Burp / Jython)
# ---------------------------------------------------------------------------
try:
    from burp import IBurpExtender, ITab
    from javax.swing import (JPanel, JTextArea, JButton, JLabel, JScrollPane,
                             BorderFactory, JTextField)
    from javax.swing.border import EmptyBorder
    from java.awt import BorderLayout, FlowLayout, Font

    class BurpExtender(IBurpExtender, ITab):

        def registerExtenderCallbacks(self, callbacks):
            self._callbacks = callbacks
            self._helpers = callbacks.getHelpers()
            callbacks.setExtensionName("BGJ Decoder")
            self._build_ui()
            callbacks.addSuiteTab(self)

            callbacks.printOutput("BGJ Decoder loaded successfully")
            callbacks.printOutput("Use the 'BGJ Decoder' tab to decode values")
            callbacks.printOutput("Author: urhnrblpntstr")

        # ITab
        def getTabCaption(self):
            return "BGJ Decoder"

        def getUiComponent(self):
            return self._panel

        # ---- UI construction ------------------------------------------------
        def _build_ui(self):
            self._panel = JPanel(BorderLayout(0, 10))
            self._panel.setBorder(EmptyBorder(12, 12, 12, 12))

            # --- NORTH: input field + Decode button ---
            input_panel = JPanel(BorderLayout(8, 6))
            title = JLabel("BGJ Decoder")
            title.setFont(Font("SansSerif", Font.BOLD, 14))
            input_panel.add(title, BorderLayout.NORTH)

            mid = JPanel(BorderLayout(8, 0))
            mid.add(JLabel("input value:"), BorderLayout.WEST)
            self._input_field = JTextField()
            self._input_field.setFont(Font("Monospaced", Font.PLAIN, 13))
            mid.add(self._input_field, BorderLayout.CENTER)

            decode_btn = JButton("Decode", actionPerformed=lambda e: self._do_decode())
            mid.add(decode_btn, BorderLayout.EAST)
            input_panel.add(mid, BorderLayout.CENTER)

            self._panel.add(input_panel, BorderLayout.NORTH)

            # --- CENTER: read-only decoded JSON output ---
            self._plaintext = JTextArea()
            self._plaintext.setEditable(False)
            self._plaintext.setFont(Font("Monospaced", Font.PLAIN, 13))
            self._plaintext.setLineWrap(True)
            pt_scroll = JScrollPane(self._plaintext)
            pt_scroll.setBorder(BorderFactory.createTitledBorder("Decoded JSON"))
            self._panel.add(pt_scroll, BorderLayout.CENTER)

        # ---- Actions ---------------------------------------------------------
        def _do_decode(self):
            b64 = self._input_field.getText().strip()
            if not b64:
                self._plaintext.setText("Enter a base64 value above and click Decode.")
                return

            try:
                plaintext = decode_result(b64)
            except:
                import traceback
                self._plaintext.setText("Decode error:\n" + traceback.format_exc())
                return

            if not plaintext:
                self._plaintext.setText("Decode returned empty result.")
                return

            try:
                parsed = json.loads(plaintext)
                self._plaintext.setText(json.dumps(parsed, indent=2, ensure_ascii=False))
            except:
                self._plaintext.setText(plaintext)

            self._plaintext.setCaretPosition(0)

except ImportError:
    pass  # Not running in Burp -- core functions still available for testing
