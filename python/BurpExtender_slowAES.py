# Burp Suite Extension: slowAES Parameter Decryptor/Encryptor
# Language: Python (Jython)
# Load via: Extender > Extensions > Add > Extension Type: Python

from burp import IBurpExtender, ITab
from javax.swing import (JPanel, JTextArea, JButton, JLabel, JScrollPane,
                         BorderFactory, BoxLayout, Box, JTextField, JSplitPane)
from javax.swing.border import EmptyBorder
from java.awt import BorderLayout, FlowLayout, Font, Color, Dimension
import json
import os

# ============================================================
# slowAES Python port (matches devrandom/slowaes JS behavior)
# ============================================================

SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]

RSBOX = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
]

RCON = [
    0x8d,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,
    0xab,0x4d,0x9a,0x2f,0x5e,0xbc,0x63,0xc6,0x97,0x35,0x6a,0xd4,0xb3,
    0x7d,0xfa,0xef,0xc5,0x91,0x39,0x72,0xe4,0xd3,0xbd,0x61,0xc2,0x9f,
    0x25,0x4a,0x94,0x33,0x66,0xcc,0x83,0x1d,0x3a,0x74,0xe8,0xcb,0x8d,
    0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,
    0x4d,0x9a,0x2f,0x5e,0xbc,0x63,0xc6,0x97,0x35,0x6a,0xd4,0xb3,0x7d,
    0xfa,0xef,0xc5,0x91,0x39,0x72,0xe4,0xd3,0xbd,0x61,0xc2,0x9f,0x25,
    0x4a,0x94,0x33,0x66,0xcc,0x83,0x1d,0x3a,0x74,0xe8,0xcb,0x8d,0x01,
    0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d,
    0x9a,0x2f,0x5e,0xbc,0x63,0xc6,0x97,0x35,0x6a,0xd4,0xb3,0x7d,0xfa,
    0xef,0xc5,0x91,0x39,0x72,0xe4,0xd3,0xbd,0x61,0xc2,0x9f,0x25,0x4a,
    0x94,0x33,0x66,0xcc,0x83,0x1d,0x3a,0x74,0xe8,0xcb
]


def _rotate(word):
    return word[1:] + [word[0]]


def _number_of_rounds(size):
    if size == 16:
        return 10
    elif size == 24:
        return 12
    elif size == 32:
        return 14
    else:
        return None


def _expand_key(key, size):
    nr = _number_of_rounds(size)
    if nr is None:
        expanded_key_size = 16
    else:
        expanded_key_size = 16 * (nr + 1)

    expanded_key = [0] * expanded_key_size

    for j in range(min(size, expanded_key_size)):
        expanded_key[j] = key[j]
    # If key is longer than expanded_key_size, extend the array
    for j in range(expanded_key_size, size):
        expanded_key.append(key[j])

    if nr is None:
        return expanded_key

    current_size = size
    rcon_iter = 1
    while current_size < expanded_key_size:
        t = [expanded_key[current_size - 4 + k] for k in range(4)]
        if current_size % size == 0:
            t = _rotate(t)
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[rcon_iter]
            rcon_iter += 1
        elif size > 24 and current_size % size == 16:
            t = [SBOX[b] for b in t]
        for m in range(4):
            expanded_key[current_size] = expanded_key[current_size - size] ^ t[m]
            current_size += 1

    return expanded_key


def _create_round_key(expanded_key, pointer):
    round_key = [0] * 16
    for i in range(4):
        for j in range(4):
            idx = pointer + i * 4 + j
            if idx < len(expanded_key):
                round_key[j * 4 + i] = expanded_key[idx]
    return round_key


def _add_round_key(state, round_key):
    return [state[i] ^ round_key[i] for i in range(16)]


def _inv_sub_bytes(state):
    return [RSBOX[b] for b in state]


def _inv_shift_rows(state):
    # slowAES uses row-major: row i is state[i*4 .. i*4+3]
    # Inverse shift: rotate row i right by i positions
    s = state[:]
    # Row 0: no shift
    # Row 1: rotate right by 1
    s[4], s[5], s[6], s[7] = state[7], state[4], state[5], state[6]
    # Row 2: rotate right by 2
    s[8], s[9], s[10], s[11] = state[10], state[11], state[8], state[9]
    # Row 3: rotate right by 3
    s[12], s[13], s[14], s[15] = state[13], state[14], state[15], state[12]
    return s


def _gm(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1b
        b >>= 1
    return p


def _inv_mix_columns(state):
    # slowAES row-major: column c is at indices [c, 4+c, 8+c, 12+c]
    out = state[:]
    for c in range(4):
        s0, s1, s2, s3 = state[c], state[4+c], state[8+c], state[12+c]
        out[c]    = _gm(14,s0) ^ _gm(11,s1) ^ _gm(13,s2) ^ _gm(9,s3)
        out[4+c]  = _gm(9,s0)  ^ _gm(14,s1) ^ _gm(11,s2) ^ _gm(13,s3)
        out[8+c]  = _gm(13,s0) ^ _gm(9,s1)  ^ _gm(14,s2) ^ _gm(11,s3)
        out[12+c] = _gm(11,s0) ^ _gm(13,s1) ^ _gm(9,s2)  ^ _gm(14,s3)
    return out


def _sub_bytes(state):
    return [SBOX[b] for b in state]


def _shift_rows(state):
    s = state[:]
    # Row 0: no shift
    # Row 1: rotate left by 1
    s[4], s[5], s[6], s[7] = state[5], state[6], state[7], state[4]
    # Row 2: rotate left by 2
    s[8], s[9], s[10], s[11] = state[10], state[11], state[8], state[9]
    # Row 3: rotate left by 3
    s[12], s[13], s[14], s[15] = state[15], state[12], state[13], state[14]
    return s


def _mix_columns(state):
    out = state[:]
    for c in range(4):
        s0, s1, s2, s3 = state[c], state[4+c], state[8+c], state[12+c]
        out[c]    = _gm(2,s0) ^ _gm(3,s1) ^ s2 ^ s3
        out[4+c]  = s0 ^ _gm(2,s1) ^ _gm(3,s2) ^ s3
        out[8+c]  = s0 ^ s1 ^ _gm(2,s2) ^ _gm(3,s3)
        out[12+c] = _gm(3,s0) ^ s1 ^ s2 ^ _gm(2,s3)
    return out


def _aes_encrypt_block(block, expanded_key, nr):
    state = [0] * 16
    for i in range(4):
        for j in range(4):
            state[i + j * 4] = block[i * 4 + j]

    if nr is None:
        state = _add_round_key(state, _create_round_key(expanded_key, 0))
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _add_round_key(state, _create_round_key(expanded_key, 0))
    else:
        state = _add_round_key(state, _create_round_key(expanded_key, 0))
        for r in range(1, nr):
            state = _sub_bytes(state)
            state = _shift_rows(state)
            state = _mix_columns(state)
            state = _add_round_key(state, _create_round_key(expanded_key, 16 * r))
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _add_round_key(state, _create_round_key(expanded_key, 16 * nr))

    output = [0] * 16
    for k in range(4):
        for l in range(4):
            output[k * 4 + l] = state[k + l * 4]
    return output


def _aes_decrypt_block(block, expanded_key, nr):
    state = [0] * 16
    for i in range(4):
        for j in range(4):
            state[i + j * 4] = block[i * 4 + j]

    if nr is None:
        # Null rounds: matches JS behavior where null coerces to 0
        state = _add_round_key(state, _create_round_key(expanded_key, 0))
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, _create_round_key(expanded_key, 0))
    else:
        state = _add_round_key(state, _create_round_key(expanded_key, 16 * nr))
        for r in range(nr - 1, 0, -1):
            state = _inv_shift_rows(state)
            state = _inv_sub_bytes(state)
            state = _add_round_key(state, _create_round_key(expanded_key, 16 * r))
            state = _inv_mix_columns(state)
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, _create_round_key(expanded_key, 0))

    output = [0] * 16
    for k in range(4):
        for l in range(4):
            output[k * 4 + l] = state[k + l * 4]
    return output


def slowaes_decrypt_cbc(cipher_bytes, key, iv):
    size = len(key)
    nr = _number_of_rounds(size)
    expanded_key = _expand_key(key, size)

    result = []
    prev_block = iv[:16]

    for j in range(0, len(cipher_bytes), 16):
        ct_block = cipher_bytes[j:j + 16]
        decrypted = _aes_decrypt_block(ct_block, expanded_key, nr)
        for i in range(16):
            result.append(decrypted[i] ^ prev_block[i])
        prev_block = ct_block

    # Unpad matching slowAES unpadBytesOut exactly
    pad_count = 0
    pad_byte = -1
    block_size = 16
    i = len(result) - 1
    while i >= len(result) - 1 - block_size:
        if result[i] <= block_size:
            if pad_byte == -1:
                pad_byte = result[i]
            if result[i] != pad_byte:
                pad_count = 0
                break
            pad_count += 1
        else:
            break
        if pad_count == pad_byte:
            break
        i -= 1
    if pad_count > 0:
        result = result[:-pad_count]

    return result


def slowaes_encrypt_cbc(plain_bytes, key, iv):
    size = len(key)
    nr = _number_of_rounds(size)
    expanded_key = _expand_key(key, size)

    # PKCS#7 padding
    pad_len = 16 - (len(plain_bytes) % 16)
    padded = plain_bytes + [pad_len] * pad_len

    result = []
    prev_block = iv[:16]

    for j in range(0, len(padded), 16):
        pt_block = padded[j:j + 16]
        xored = [pt_block[i] ^ prev_block[i] for i in range(16)]
        encrypted = _aes_encrypt_block(xored, expanded_key, nr)
        result.extend(encrypted)
        prev_block = encrypted

    return result


# ============================================================
# Helpers
# ============================================================

def to_numbers(hex_str):
    return [int(hex_str[i:i+2], 16) for i in range(0, len(hex_str), 2)]


def to_hex(byte_array):
    return ''.join(('%02x' % b) for b in byte_array)


def hex2bin(hex_str):
    return ''.join(chr(int(hex_str[i:i+2], 16)) for i in range(0, len(hex_str), 2))


def decrypt_q(q_value):
    """Decrypt slowAES parameter value.

    Format: {hex_length}h{hex_shared_key}h{hex_ciphertext}
    Returns the decrypted plaintext string.
    """
    parts = q_value.split('h')
    if len(parts) < 3:
        return None

    expected_len = int(parts[0], 16)
    shared_key = to_numbers(parts[1])
    ciphertext = to_numbers(parts[2])

    # Derive AES key: shared_key[-16:] >> 1 each, concat shared_key[3:13] reversed
    aes_key = [b >> 1 for b in shared_key[-16:]] + list(reversed(shared_key[3:13]))

    # Decrypt
    plain_bytes = slowaes_decrypt_cbc(ciphertext, aes_key, shared_key)

    # Convert to string: toHex -> hex2bin -> utf8
    hex_result = to_hex(plain_bytes)
    bin_result = hex2bin(hex_result)

    return bin_result[:expected_len]


def encrypt_q(plaintext):
    """Encrypt a plaintext string into a parameter value.

    Mirrors the JS enc() function:
    1. Generate 32 random bytes as shared_key
    2. Derive 26-byte AES key
    3. CBC encrypt with shared_key as IV
    4. Return formatted: hex(len)h{hex_shared_key}h{hex_ciphertext}
    """
    shared_key = list(bytearray(os.urandom(32)))

    # Derive AES key: shared_key[-16:] >> 1 each, concat shared_key[3:13] reversed
    aes_key = [b >> 1 for b in shared_key[-16:]] + list(reversed(shared_key[3:13]))

    # Convert string to byte array (UTF-8 encode, then byte values)
    plain_bytes = list(bytearray(plaintext.encode('utf-8')))

    # CBC encrypt
    ciphertext = slowaes_encrypt_cbc(plain_bytes, aes_key, shared_key)

    return '%x' % len(plaintext) + 'h' + to_hex(shared_key) + 'h' + to_hex(ciphertext)


# ============================================================
# Burp Suite Extension
# ============================================================

class BurpExtender(IBurpExtender, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("slowAES Parameter Decryptor/Encryptor")

        self._build_ui()
        callbacks.addSuiteTab(self)

        callbacks.printOutput("slowAES Parameter Decryptor/Encryptor loaded successfully")
        callbacks.printOutput("Use the 'slowAES' tab to decrypt and encrypt parameter values")
        callbacks.printOutput("Author: urhnrblpntstr")

    # -- ITab --
    def getTabCaption(self):
        return "slowAES"

    def getUiComponent(self):
        return self._panel

    # -- UI --
    def _build_ui(self):
        self._panel = JPanel(BorderLayout(0, 10))
        self._panel.setBorder(EmptyBorder(12, 12, 12, 12))

        # --- Top: input section ---
        input_panel = JPanel(BorderLayout(8, 6))

        title = JLabel("slowAES Parameter Decryptor/Encryptor")
        title.setFont(Font("SansSerif", Font.BOLD, 14))
        input_panel.add(title, BorderLayout.NORTH)

        mid = JPanel(BorderLayout(8, 0))
        mid.add(JLabel("input value:"), BorderLayout.WEST)
        self._input_field = JTextField()
        self._input_field.setFont(Font("Monospaced", Font.PLAIN, 13))
        self._input_field.addActionListener(lambda e: self._do_decrypt())
        mid.add(self._input_field, BorderLayout.CENTER)

        decrypt_btn = JButton("Decrypt", actionPerformed=lambda e: self._do_decrypt())
        mid.add(decrypt_btn, BorderLayout.EAST)

        input_panel.add(mid, BorderLayout.CENTER)

        hint = JLabel("Paste the encrypted value")
        hint.setFont(Font("SansSerif", Font.ITALIC, 11))
        hint.setForeground(Color.GRAY)
        input_panel.add(hint, BorderLayout.SOUTH)

        self._panel.add(input_panel, BorderLayout.NORTH)

        # --- Center: editable plaintext ---
        self._plaintext = JTextArea()
        self._plaintext.setEditable(True)
        self._plaintext.setFont(Font("Monospaced", Font.PLAIN, 13))
        self._plaintext.setLineWrap(True)
        self._plaintext.setWrapStyleWord(True)
        pt_scroll = JScrollPane(self._plaintext)
        pt_scroll.setBorder(BorderFactory.createTitledBorder("Plaintext"))

        # --- Bottom: encrypt output ---
        bottom_panel = JPanel(BorderLayout(0, 4))

        encrypt_btn = JButton("Encrypt", actionPerformed=lambda e: self._do_encrypt())
        btn_panel = JPanel(FlowLayout(FlowLayout.LEFT))
        btn_panel.add(encrypt_btn)
        bottom_panel.add(btn_panel, BorderLayout.NORTH)

        self._output = JTextArea()
        self._output.setEditable(False)
        self._output.setFont(Font("Monospaced", Font.PLAIN, 13))
        self._output.setLineWrap(True)
        self._output.setWrapStyleWord(True)
        ct_scroll = JScrollPane(self._output)
        ct_scroll.setBorder(BorderFactory.createTitledBorder("Encrypted Output"))
        bottom_panel.add(ct_scroll, BorderLayout.CENTER)

        # Split pane between plaintext editor and encrypt output
        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, pt_scroll, bottom_panel)
        split.setResizeWeight(0.5)
        self._panel.add(split, BorderLayout.CENTER)

    def _do_decrypt(self):
        q_val = self._input_field.getText().strip()
        if not q_val:
            self._plaintext.setText("Enter a value above and click Decrypt.")
            return

        # Strip q= prefix or full URL if pasted
        if '?' in q_val:
            for part in q_val.split('?')[1].split('&'):
                if part.startswith('q='):
                    q_val = part[2:]
                    break
        elif q_val.startswith('q='):
            q_val = q_val[2:]

        parts = q_val.split('h')
        if len(parts) < 3:
            self._plaintext.setText("Invalid format. Expected: {hex_len}h{shared_key}h{ciphertext}")
            return

        try:
            decrypted = decrypt_q(q_val)
        except Exception as e:
            self._plaintext.setText("Decryption error: %s" % str(e))
            return

        if not decrypted:
            self._plaintext.setText("Decryption returned empty result.")
            return

        # Try to pretty-print JSON, otherwise show raw
        try:
            parsed = json.loads(decrypted)
            self._plaintext.setText(json.dumps(parsed, indent=2, ensure_ascii=False))
        except Exception:
            self._plaintext.setText(decrypted)

        self._plaintext.setCaretPosition(0)

    def _do_encrypt(self):
        plaintext = self._plaintext.getText().strip()
        if not plaintext:
            self._output.setText("Enter plaintext above and click Encrypt.")
            return

        try:
            q_val = encrypt_q(plaintext)
        except Exception as e:
            self._output.setText("Encryption error: %s" % str(e))
            return

        self._output.setText(q_val)
        self._output.setCaretPosition(0)
