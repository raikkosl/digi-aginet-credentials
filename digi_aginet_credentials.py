#!/usr/bin/env python3
"""Read credentials from your own TP-Link Aginet router (XGB430v Pro / XB232v Pro).

Run:
    python3 digi_aginet_credentials.py
    python3 digi_aginet_credentials.py --debug
    python3 digi_aginet_credentials.py --product-id 0x40980001
    python3 digi_aginet_credentials.py --file backup.bin --product-id 0x...

Requires Python 3.9+ and an already installed cryptography or pycryptodomex
or pycryptodome package. Never downloads packages or executes router JavaScript.
"""

import sys

sys.dont_write_bytecode = True

if sys.version_info < (3, 9):
    print("Se necesita Python 3.9 o posterior. Actualiza Python y vuelve a ejecutar el programa.",
          file=sys.stderr)
    sys.exit(1)

import argparse
import base64
import getpass
import hashlib
import hmac
import html
import http.client
import http.cookies
import ipaddress
import json
import re
import secrets
import socket
import ssl
import warnings
import xml.etree.ElementTree as ET
import zlib
from html.parser import HTMLParser
from typing import NamedTuple
from urllib.parse import quote, urljoin, urlsplit


MAX_RESPONSE = 4 * 1024 * 1024
MAX_XML = 4 * 1024 * 1024


class ProductId(NamedTuple):
    label: str
    value: int


class DesKey(NamedTuple):
    label: str
    key: bytes


KNOWN_PRODUCT_IDS = (
    ProductId("XGB430v Pro", 1083710977),
    ProductId("XB232v Pro", 502691585),
)
BASE_KEY = bytes.fromhex("748da50bf93e2dcf")
STATIC_DES_KEYS = (
    DesKey("TP-Link static 478d", bytes.fromhex("478da50bf9e3d2cf")),
    DesKey("TP-Link base 748d", BASE_KEY),
)
TIMEOUT = 12
EMPTY_VALUES = {"", "(null)", "null", "none", "n/a"}
ENABLED_VALUES = {"1", "true", "enabled"}

_QUOTED_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_LEAF_LINE_RE = re.compile(
    r'^([ \t]*)<([A-Za-z_][\w:.-]*)\s+val=(?:"(.*)"|(.*?))[ \t]*/>[ \t]*$'
)
_LEAF_TAG_START_RE = re.compile(r"<[A-Za-z_][\w:.-]*\s+val=")
_LEAF_INLINE_RE = re.compile(
    r'<([A-Za-z_][\w:.-]*)\s+val=(?:"([^"]*)"|([^<>]*?))\s*/>'
)


class RouterError(Exception):
    """A deliberately secret-free diagnostic."""


def md5(data):
    return hashlib.md5(data, usedforsecurity=False).digest()


def strip_html_comments(text):
    return _HTML_COMMENT_RE.sub("", text)


def _is_commented_out(text, start):
    line_start = text.rfind("\n", 0, start) + 1
    prefix = _QUOTED_RE.sub("", text[line_start:start])
    if "//" in prefix:
        return True
    last_open = text.rfind("/*", 0, start)
    last_close = text.rfind("*/", 0, start)
    return last_open > last_close


def _strip_js_line_comments(text):
    """Strip /* ... */ and // comments (full-line and inline) outside quoted strings."""
    out = []
    i, n = 0, len(text)
    in_quote = None
    while i < n:
        ch = text[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote or ch == "\n":
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                break
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def looks_like_xml(blob):
    head = blob.lstrip()
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:].lstrip()
    return head.startswith((b"<?xml", b"<DslCpeConfig", b"<Device", b"<InternetGatewayDevice", b"<Config"))


def parse_product_id(raw):
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip()
        if not text:
            return None
        try:
            value = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            if re.fullmatch(r"[0-9a-fA-F]{8}", text):
                value = int(text, 16)
            else:
                return None
    if not 0 <= value <= 0xFFFFFFFF:
        raise RouterError("ProductID fuera del rango de 32 bits.")
    return value


class Crypto:
    """No installation, networking, file access or persistent state."""

    def __init__(self):
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            try:
                from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
            except ImportError:
                from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
            self.backend = "cryptography"
            self.package = "cryptography"
            self.Cipher, self.AES, self.DES, self.modes = Cipher, algorithms.AES, TripleDES, modes
            self.InvalidTag = InvalidTag
        except ImportError:
            try:
                from Cryptodome.Cipher import AES, DES
                self.package = "pycryptodomex"
            except ImportError:
                try:
                    from Crypto.Cipher import AES, DES
                    self.package = "pycryptodome"
                except ImportError:
                    raise RouterError(
                        "Falta una biblioteca criptográfica local: cryptography, "
                        "pycryptodomex o pycryptodome.\n"
                        "Instala una ejecutando con el mismo Python:\n"
                        "  python3 -m pip install cryptography\n"
                        "No se han solicitado datos ni realizado conexiones."
                    ) from None
            self.backend = "pycrypto"
            self.AES, self.DES = AES, DES
            self.InvalidTag = ValueError

    def des_decrypt(self, key, data):
        if self.backend == "cryptography":
            ctx = self.Cipher(self.DES(key * 3), self.modes.ECB()).decryptor()
            return ctx.update(data) + ctx.finalize()
        return self.DES.new(key, self.DES.MODE_ECB).decrypt(data)

    def aes(self, key, iv, data, decrypt=False):
        if self.backend == "cryptography":
            cipher = self.Cipher(self.AES(key), self.modes.CBC(iv))
            ctx = cipher.decryptor() if decrypt else cipher.encryptor()
            return ctx.update(data) + ctx.finalize()
        ctx = self.AES.new(key, self.AES.MODE_CBC, iv=iv)
        return ctx.decrypt(data) if decrypt else ctx.encrypt(data)

    def aes_gcm_encrypt(self, key, iv, data):
        if self.backend == "cryptography":
            ctx = self.Cipher(self.AES(key), self.modes.GCM(iv)).encryptor()
            ct = ctx.update(data) + ctx.finalize()
            return ct, ctx.tag
        ctx = self.AES.new(key, self.AES.MODE_GCM, nonce=iv)
        return ctx.encrypt_and_digest(data)

    def aes_gcm_decrypt(self, key, iv, ciphertext, tag):
        if self.backend == "cryptography":
            try:
                ctx = self.Cipher(self.AES(key), self.modes.GCM(iv, tag)).decryptor()
                return ctx.update(ciphertext) + ctx.finalize()
            except self.InvalidTag:
                raise ValueError("Tag GCM inválido.") from None
        ctx = self.AES.new(key, self.AES.MODE_GCM, nonce=iv)
        return ctx.decrypt_and_verify(ciphertext, tag)


def check_requirements():
    try:
        crypto = Crypto()
    except RouterError:
        raise
    except Exception:
        raise RouterError(
            "No se pudo cargar la biblioteca criptográfica local.\n"
            "Repárala con: python3 -m pip install --upgrade --force-reinstall cryptography"
        ) from None
    try:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        encrypted = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
        des_plain = crypto.des_decrypt(
            bytes.fromhex("133457799bbcdff1"), bytes.fromhex("85e813540f0ab405"))
        if (crypto.aes(key, iv, plain) != encrypted
                or crypto.aes(key, iv, encrypted, decrypt=True) != plain
                or des_plain != bytes.fromhex("0123456789abcdef")):
            raise ValueError
        gcm_key, gcm_iv, gcm_plain = bytes(16), bytes(12), bytes(16)
        gcm_ct, gcm_tag = crypto.aes_gcm_encrypt(gcm_key, gcm_iv, gcm_plain)
        if (gcm_ct != bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
                or gcm_tag != bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")
                or crypto.aes_gcm_decrypt(gcm_key, gcm_iv, gcm_ct, gcm_tag) != gcm_plain):
            raise ValueError
        bad_tag = bytes([gcm_tag[0] ^ 1]) + gcm_tag[1:]
        try:
            crypto.aes_gcm_decrypt(gcm_key, gcm_iv, gcm_ct, bad_tag)
        except ValueError:
            pass
        else:
            raise ValueError
    except Exception:
        raise RouterError(
            f"La biblioteca {crypto.package} no supera la comprobación AES-CBC/GCM/DES."
        ) from None
    try:
        if md5(b"").hex() != "d41d8cd98f00b204e9800998ecf8427e":
            raise ValueError
    except Exception:
        raise RouterError("Este Python no admite hashlib.md5(..., usedforsecurity=False).") from None
    return crypto


def derive_key(product_id):
    if not isinstance(product_id, int) or not 0 <= product_id <= 0xFFFFFFFF:
        raise RouterError("ProductID fuera del rango de 32 bits.")
    ascii_hex = f"{product_id:08x}".encode("ascii")
    return bytes(a ^ b for a, b in zip(BASE_KEY, ascii_hex))


def decompress_lzss(src):
    """TP-Link's bitstream: size endian varies; 16-bit flag words are LE."""
    if len(src) < 5:
        raise RouterError("Backup comprimido truncado.")
    sizes = [int.from_bytes(src[:4], order) for order in ("big", "little")]
    sizes = list(dict.fromkeys(n for n in sizes if 1 <= n <= MAX_XML))
    if not sizes:
        raise RouterError(
            f"Tamaño LZSS inválido o superior al límite de 4 MiB (cabecera={src[:8].hex()})."
        )
    successes = []
    for size in sizes:
        pos, flags, bits_left = 5, 0, 0
        out = bytearray(src[4:5])

        def take():
            nonlocal pos
            if pos >= len(src):
                raise ValueError
            value = src[pos]
            pos += 1
            return value

        def bit():
            nonlocal flags, bits_left
            if not bits_left:
                flags = take() | (take() << 8)
                bits_left = 16
            bits_left -= 1
            return (flags >> bits_left) & 1

        def variable():
            value = 1
            for _ in range(24):
                value = (value << 1) | bit()
                if not bit():
                    return value
            raise ValueError

        try:
            while len(out) < size:
                if bit():
                    count = variable() + 2
                    high = (variable() - 2) << 8
                    distance = high + take() + 1
                    if distance > len(out) or count > size - len(out):
                        raise ValueError
                    for _ in range(count):
                        out.append(out[-distance])
                else:
                    out.append(take())
            if len(src) - pos > 7 or any(src[pos:]):
                raise ValueError
            if not looks_like_xml(out):
                raise ValueError
            successes.append(bytes(out))
        except (ValueError, IndexError):
            continue
    if len(successes) != 1:
        raise RouterError(
            f"LZSS truncado, corrupto o formato no compatible (cabecera={src[:8].hex()}, len={len(src)})."
        )
    return successes[0]


def verify_md5_payload(plain):
    """Accept zero-padding (0..7 bytes) and PKCS#5/PKCS#7 padding (1..8 bytes)."""
    if len(plain) < 17:
        return None
    digest = plain[:16]
    body = plain[16:]
    for padding in range(8):
        if padding and body[-padding:] != b"\0" * padding:
            continue
        candidate = body[:-padding] if padding else body
        if hmac.compare_digest(digest, md5(candidate)):
            return candidate
    pad = body[-1]
    if 1 <= pad <= 8 and body[-pad:] == bytes([pad]) * pad:
        candidate = body[:-pad]
        if hmac.compare_digest(digest, md5(candidate)):
            return candidate
    return None


def decrypt_backup(data, crypto, product_ids=(), debug=False):
    if looks_like_xml(data):
        return data.rstrip(b"\0")
    if len(data) < 24 or len(data) > MAX_RESPONSE or len(data) % 8:
        raise RouterError(
            f"La descarga no es un backup DES válido (longitud={len(data)} bytes, "
            f"mod8={len(data) % 8}, mod16={len(data) % 16}, cabecera={data[:16].hex()})."
        )
    key_candidates = []
    seen_keys = set()

    def add_key(label, key):
        if key not in seen_keys:
            seen_keys.add(key)
            key_candidates.append((label, key))

    for label, pid in product_ids:
        add_key(f"{label} (ProductID={pid} / 0x{pid:08x})", derive_key(pid))
    for label, pid in KNOWN_PRODUCT_IDS:
        add_key(f"{label} (ProductID={pid} / 0x{pid:08x})", derive_key(pid))
    for label, key in STATIC_DES_KEYS:
        add_key(label, key)

    payload = None
    matched_label = None
    for label, key in key_candidates:
        plain = crypto.des_decrypt(key, data)
        candidate = verify_md5_payload(plain)
        if candidate is not None:
            payload = candidate
            matched_label = label
            break

    if payload is None:
        tried = ", ".join(lbl for lbl, _ in key_candidates)
        raise RouterError(
            "MD5 incorrecto: clave/ProductID no compatible o el firmware usa otro cifrado "
            f"(ej. AES). Longitud={len(data)} bytes (mod16={len(data) % 16}), "
            f"cabecera={data[:16].hex()}. Claves probadas: {tried}. "
            "Si conoces el ProductID del XB232v Pro, reintenta con --product-id <valor>."
        )
    if debug:
        print(f"[debug] Backup autenticado con: {matched_label}", file=sys.stderr)
    if looks_like_xml(payload):
        return payload.rstrip(b"\0")
    return decompress_lzss(payload).rstrip(b"\0")


def _escape_xml_attr(value):
    value = re.sub(
        r"&(?:#[0-9]+|#x[0-9a-fA-F]+|amp|lt|gt|quot|apos);",
        lambda entity: html.unescape(entity[0]), value,
    )
    value = html.escape(value, quote=True)
    # \x26 evita que navegadores o editores decodifiquen entidades HTML al copiar.
    return (
        value.replace("\r", "\x26#13;")
        .replace("\n", "\x26#10;")
        .replace("\t", "\x26#9;")
    )


def parse_config(data):
    """Accept XML and the actual TP-Link val=bare dialect, without eval/DTD."""
    if len(data) > MAX_XML:
        raise RouterError("Configuración demasiado grande.")
    try:
        text = data.rstrip(b"\0").decode("utf-8-sig")
    except UnicodeError:
        raise RouterError("Codificación de configuración no compatible.") from None
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        raise RouterError("Configuración con DTD/entidades no admitida.")
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        pass

    def leaf_inline(match):
        value = match[2] if match[2] is not None else match[3].rstrip()
        return f'<{match[1]} val="{_escape_xml_attr(value)}" />'

    def structural(match):
        tag = match[0]
        if " val=" in tag or tag.startswith(("<?", "<!", "</")):
            return tag
        return re.sub(r'(\s[\w:.-]+)=(?!["\'])([^\s<>/]+)', r'\1="\2"', tag)

    rebuilt = []
    for line in text.splitlines(keepends=True):
        if line.endswith("\r\n"):
            core, ending = line[:-2], "\r\n"
        elif line.endswith("\n"):
            core, ending = line[:-1], "\n"
        else:
            core, ending = line, ""

        match = _LEAF_LINE_RE.match(core) if len(_LEAF_TAG_START_RE.findall(core)) == 1 else None
        if match:
            indent, tag = match[1], match[2]
            value = match[3] if match[3] is not None else match[4]
            rebuilt.append(f'{indent}<{tag} val="{_escape_xml_attr(value)}" />{ending}')
            continue

        patched = _LEAF_INLINE_RE.sub(leaf_inline, core)
        patched = re.sub(r"<[^>]+>", structural, patched)
        rebuilt.append(patched + ending)

    try:
        return ET.fromstring("".join(rebuilt))
    except ET.ParseError:
        raise RouterError("Estructura de configuración no compatible; no se imprimirá XML.") from None


def _is_nonempty(value):
    return value is not None and value.strip().lower() not in EMPTY_VALUES


def _is_enabled(value):
    return value is not None and value.strip().lower() in ENABLED_VALUES


def first_nonempty(fields, *keys):
    """Devuelve el primer valor no vacío de 'fields' (dict en minúsculas) entre 'keys'."""
    return next((fields[k] for k in keys if k in fields and _is_nonempty(fields[k])), None)


def credential_groups(root):
    """Keep fields in their actual account/PPP/voice context; never guess SIP."""
    groups = {"Cuentas admin/user": [], "PPPoE": [], "VoIP / SIP": []}
    user_fields = {"username", "user", "name", "password", "role", "enable"}
    sip_fields = {
        "authusername", "authpassword", "authuserid", "username", "password",
        "uri", "directorynumber", "proxyserver", "registrarserver",
        "outboundproxy", "useragentdomain", "multiauthusername",
        "multiauthpassword", "multivoipnum", "multiproxyserver",
        "multioutboundproxy", "multiuseragentdomain", "multienable",
        "enable", "status", "multistatus",
    }

    def walk(node, path, ancestors, inherited_enable=None):
        tag = node.tag.rsplit("}", 1)[-1]
        index = node.attrib.get("instance", node.attrib.get("Instance", ""))
        path = path + "/" + tag + (f"[{index}]" if index else "")
        values = {
            child.tag.rsplit("}", 1)[-1]: child.attrib.get("val", child.text or "")
            for child in node if "val" in child.attrib or (len(child) == 0 and child.text)
        }
        lower = {k.lower(): (k, v) for k, v in values.items()}
        if "enable" in lower and _is_nonempty(lower["enable"][1]):
            node_enable = lower["enable"][1]
        else:
            node_enable = inherited_enable
        tag_l = tag.lower()
        ancestors_l = [a.lower() for a in ancestors]

        if tag_l == "x_tp_usercfg":
            picked = {k: v for k, v in values.items() if k.lower() in {
                "adminname", "adminusername", "adminpwd", "adminpwdbackup",
                "username", "userpwd", "userpwdbackup",
            }}
            if picked:
                groups["Cuentas admin/user"].append((path, picked, node_enable))
        elif tag_l == "user" and "users" in ancestors_l:
            picked = {k: v for k, v in values.items() if k.lower() in user_fields}
            if "password" in lower or "username" in lower:
                groups["Cuentas admin/user"].append((path, picked, node_enable))
        elif any(a in ("ppp", "wanpppconnection") for a in ancestors_l + [tag_l]):
            if "username" in lower or "password" in lower:
                picked = {k: v for k, v in values.items()
                          if k.lower() in {"username", "password", "enable", "name",
                                           "connectiontype", "x_tp_connname"}}
                groups["PPPoE"].append((path, picked, node_enable))
        elif any("voice" in a for a in ancestors_l) or tag_l == "sip":
            auth_fields = set(lower) & {
                "authusername", "authpassword", "authuserid", "username", "password",
                "multiauthusername", "multiauthpassword",
            }
            if auth_fields:
                picked = {k: v for k, v in values.items() if k.lower() in sip_fields}
                groups["VoIP / SIP"].append((path, picked, node_enable))

        if len(ancestors) > 128:
            raise RouterError("Configuración excesivamente anidada.")
        if tag_l in ("line", "voiceprofile", "interface", "wanpppconnection"):
            next_enable = node_enable
        else:
            next_enable = inherited_enable
        for child in node:
            if len(child):
                walk(child, path, ancestors + [tag], next_enable)

    walk(root, "", [])
    return groups


def display_value(value):
    if not _is_nonempty(value):
        return "(no disponible)"
    if re.fullmatch(r"[*•]+", value):
        return "(oculto)"
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in value)


def select_accounts(candidates):
    """Return highest-priority unique account pairs with context labels."""
    valid = [(ctx, pair, enabled) for ctx, pair, enabled in candidates
             if any(_is_nonempty(v) for v in pair)]
    if not valid:
        return []

    def rank(item):
        _, pair, enabled = item
        return (_is_enabled(enabled), all(_is_nonempty(v) for v in pair))

    best = max(map(rank, valid))
    dedup = {}
    for ctx, pair, enabled in valid:
        if rank((ctx, pair, enabled)) == best and pair not in dedup:
            dedup[pair] = ctx
    return [(ctx, pair) for pair, ctx in dedup.items()]


def credential_summary(groups):
    admins, admin_config, ppp, sip = [], [], [], []
    for path, values, inherited_enable in groups.get("Cuentas admin/user", []):
        fields = {k.lower(): v for k, v in values.items()}
        leaf_tag = path.rsplit("/", 1)[-1].split("[", 1)[0].lower()
        if leaf_tag == "x_tp_usercfg":
            admin_config.append((
                path,
                (first_nonempty(fields, "adminusername", "adminname"),
                 first_nonempty(fields, "adminpwd", "adminpwdbackup")),
                inherited_enable,
            ))
        else:
            username = first_nonempty(fields, "username", "user", "name")
            role = fields.get("role") or ""
            if username and (username.casefold() == "admin" or role.casefold() == "admin"):
                admins.append((
                    path,
                    (username, fields.get("password")),
                    first_nonempty(fields, "enable") or inherited_enable,
                ))

    for path, values, inherited_enable in groups.get("PPPoE", []):
        fields = {k.lower(): v for k, v in values.items()}
        ctx = first_nonempty(fields, "x_tp_connname", "name") or path
        ppp.append((
            ctx,
            (fields.get("username"), fields.get("password")),
            first_nonempty(fields, "enable") or inherited_enable,
        ))

    for path, values, inherited_enable in groups.get("VoIP / SIP", []):
        fields = {k.lower(): v for k, v in values.items()}
        en = first_nonempty(fields, "multienable", "enable") or inherited_enable
        primary_user = first_nonempty(fields, "authusername", "authuserid", "username")
        primary_pass = first_nonempty(fields, "authpassword", "password")
        if primary_user is not None or primary_pass is not None:
            ctx = first_nonempty(fields, "directorynumber", "uri") or path
            sip.append((ctx, (primary_user, primary_pass), en))
        multi_user = first_nonempty(fields, "multiauthusername")
        multi_pass = first_nonempty(fields, "multiauthpassword")
        if multi_user is not None or multi_pass is not None:
            ctx = first_nonempty(fields, "multivoipnum") or path
            sip.append((ctx, (multi_user, multi_pass), en))

    return select_accounts(admins + admin_config), select_accounts(ppp), select_accounts(sip)


def print_credentials(groups):
    for index, (label, accounts) in enumerate(
            zip(("Admin", "PPPoE", "SIP"), credential_summary(groups))):
        if index:
            print()
        if not accounts:
            print(f"{label} user: (no disponible)")
            print(f"{label} password: (no disponible)")
        elif len(accounts) == 1:
            _, (username, password) = accounts[0]
            print(f"{label} user: {display_value(username)}")
            print(f"{label} password: {display_value(password)}")
        else:
            for ctx, (username, password) in accounts:
                safe_ctx = display_value(ctx)
                print(f"{label} [{safe_ctx}] user: {display_value(username)}")
                print(f"{label} [{safe_ctx}] password: {display_value(password)}")


class RouterHTTP:
    """One numeric IP, direct sockets, no proxies/DNS, redirects or TLS key log."""

    def __init__(self, address, debug=False):
        try:
            self.ip = ipaddress.ip_address(address)
        except ValueError:
            raise RouterError("Introduce solo una IP numérica, sin URL, nombre DNS ni puerto.") from None
        if self.ip.is_unspecified or self.ip.is_multicast or "%" in address:
            raise RouterError("La IP debe identificar un único equipo, sin zona IPv6.")
        self.address = str(self.ip)
        self.host = f"[{self.address}]" if self.ip.version == 6 else self.address
        self.scheme = "https"
        self.legacy_tls = False
        self.cookies = {}
        self.token = None
        self.debug = debug

    @property
    def origin(self):
        return f"{self.scheme}://{self.host}"

    def path(self, reference, base="/"):
        if "\\" in reference or any(ord(c) < 32 or ord(c) == 127 for c in reference):
            raise RouterError("Referencia de red no válida.")
        target = urlsplit(urljoin(self.origin + base, html.unescape(reference)))
        try:
            same = ipaddress.ip_address(target.hostname or "") == self.ip
            port = target.port
        except ValueError:
            same, port = False, None
        if (not same or target.scheme != self.scheme or target.username is not None
                or target.password is not None or port not in (None, 443 if self.scheme == "https" else 80)):
            raise RouterError("Bloqueada una referencia fuera de la IP/origen introducido.")
        path = target.path or "/"
        if not path.startswith("/") or path.startswith("//"):
            raise RouterError("Ruta de red no válida.")
        return path + (("?" + target.query) if target.query else "")

    def _wrap_tls(self, sock):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        if self.legacy_tls:
            try:
                context.set_ciphers("DEFAULT:@SECLEVEL=1")
            except ssl.SSLError:
                pass
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    context.minimum_version = ssl.TLSVersion.TLSv1
            except (ssl.SSLError, ValueError):
                pass
        return context.wrap_socket(sock, server_hostname=self.address)

    def _decompress_body(self, data, encoding, limit):
        enc = (encoding or "identity").strip().lower()
        if enc in ("", "identity"):
            return data
        if enc in ("gzip", "x-gzip"):
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                out = decomp.decompress(data, limit + 1)
                if len(out) > limit or decomp.unconsumed_tail:
                    raise RouterError("Respuesta descomprimida superior al límite de seguridad.")
                out += decomp.flush()
            except zlib.error:
                raise RouterError("Respuesta gzip corrupta del router.") from None
            if len(out) > limit:
                raise RouterError("Respuesta descomprimida superior al límite de seguridad.")
            if not decomp.eof:
                raise RouterError("Respuesta gzip truncada del router.")
            return out
        raise RouterError(f"Codificación HTTP no compatible ({enc}).")

    def request(self, path, method="GET", body=None, limit=MAX_RESPONSE):
        path = self.path(path)
        if method not in ("GET", "POST"):
            raise RouterError("Método HTTP no permitido.")
        port = 443 if self.scheme == "https" else 80
        sock = socket.socket(socket.AF_INET6 if self.ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
        conn = None
        try:
            sock.settimeout(TIMEOUT)
            sock.connect((self.address, port))
            if self.scheme == "https":
                sock = self._wrap_tls(sock)
            conn = http.client.HTTPConnection(self.address, port, timeout=TIMEOUT)
            conn.sock = sock
            headers = {
                "Host": self.host, "Referer": self.origin + "/", "Origin": self.origin,
                "User-Agent": "Mozilla/5.0", "Accept": "*/*",
                "Accept-Encoding": "gzip, identity", "Connection": "close",
            }
            if body is not None:
                headers["Content-Type"] = "text/plain; charset=UTF-8"
            if self.cookies:
                headers["Cookie"] = "; ".join(k + "=" + v for k, v in self.cookies.items())
            if self.token:
                headers["TokenID"] = self.token
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            status = response.status
            data = response.read(limit + 1)
            if len(data) > limit:
                raise RouterError("Respuesta del router superior al límite de seguridad.")
            if 300 <= status < 400:
                raise RouterError("El router redirige la petición; firmware/origen no compatible.")
            data = self._decompress_body(data, response.getheader("Content-Encoding"), limit)
            for key, value in response.getheaders():
                if key.lower() == "set-cookie":
                    jar = http.cookies.SimpleCookie()
                    try:
                        jar.load(value)
                    except http.cookies.CookieError:
                        raise RouterError("Cookie de sesión no válida.") from None
                    for name, morsel in jar.items():
                        val = morsel.coded_value
                        stripped_val = val.strip('"')
                        max_age_raw = str(morsel.get("max-age", "")).strip()
                        expired = False
                        if max_age_raw:
                            try:
                                expired = int(max_age_raw) <= 0
                            except ValueError:
                                pass
                        if not stripped_val or stripped_val.lower() == "deleted" or expired:
                            self.cookies.pop(name, None)
                        else:
                            self.cookies[name] = val
            return status, data
        finally:
            if conn:
                conn.close()
            sock.close()

    def text(self, path, method="GET"):
        status, data = self.request(path, method)
        if status != 200:
            raise RouterError(f"El router devuelve HTTP {status} en {path}.")
        return data.decode("utf-8", "replace")

    def connect(self):
        # Try strict TLS -> legacy TLS -> HTTP, strictly before credentials exist.
        try:
            return self.text("/")
        except ssl.SSLError:
            self.legacy_tls = True
            self.cookies.clear()
            try:
                return self.text("/")
            except (OSError, ssl.SSLError, http.client.HTTPException):
                pass
        except (OSError, http.client.HTTPException):
            pass
        self.scheme = "http"
        self.legacy_tls = False
        self.cookies.clear()
        return self.text("/")


class ScriptLinks(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.inline = []
        self._in_inline = False
        self._buf = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.links.append(src)
                self._in_inline = False
            else:
                self._in_inline = True
                self._buf = []

    def handle_data(self, data):
        if self._in_inline:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_inline:
            self.inline.append("".join(self._buf))
            self._in_inline = False
            self._buf = []


def js_variable(text, name):
    pattern = re.compile(
        r"(?<![\w$])" + re.escape(name)
        + r"""\s*=\s*(?:"([^"]*)"|'([^']*)'|(\d+))(?=[ \t]*(?:[;,]|//|/\*|\r|\n|$))"""
    )
    for match in pattern.finditer(text):
        if _is_commented_out(text, match.start()):
            continue
        return next((v for v in match.groups() if v is not None), None)
    return None


def find_source_by_filename(sources, suffix):
    for key, value in sources.items():
        if urlsplit(key).path.endswith(suffix):
            return value
    return ""


def _find_gdpr_endpoint(proxy_source):
    clean = _strip_js_line_comments(proxy_source)
    matches = re.findall(r"""["'](/cgi_gdpr\?\d+)["']""", clean)
    if matches:
        return matches[0]
    matches = re.findall(r"""["'](/cgi_gdpr)["']""", clean)
    return matches[0] if matches else None


def validate_login_sources(page, sources, debug=False):
    parsed = ScriptLinks(page)
    page_scripts = "\n".join(parsed.inline)
    page_code = page_scripts if page_scripts.strip() else strip_html_comments(page)
    merged = page_code + "\n" + "\n".join(sources.values())
    encryption = find_source_by_filename(sources, "/tpEncrypt.js")
    rsa_source = find_source_by_filename(sources, "/encrypt.js")
    proxy = find_source_by_filename(sources, "/gdprProxy.js")
    gdpr_endpoint = _find_gdpr_endpoint(proxy)
    compact_all = re.sub(r"\s+", "", merged)

    is_gcm = bool(
        re.search(r"""["']tag=["']""", proxy)
        or re.search(r"\bencryptGCM\b|\bdecryptGCM\b|CryptoJS\.mode\.GCM", merged)
    )
    cipher_mode = "gcm" if is_gcm else "cbc"

    checks = {
        "getGDPRParm": "/cgi/getGDPRParm" in merged,
        "cgi_login": "/cgi/login" in merged,
        "gdpr_endpoint": gdpr_endpoint is not None,
        "base64_passwd": "$.Base64Encoding(" in compact_all and "Passwd" in compact_all,
        "md5_name_pwd": bool(re.search(r"MD5\s*\(\s*name\s*\+\s*pwd\s*\)", encryption or merged)),
        "rsaEncrypt_nopad": bool(re.search(r"rsaEncrypt\([^;]*(?:512|1024|2048)\s*,\s*0\s*\)", encryption or merged)),
        "rsa_encrypt_fn": "$.rsa.encrypt" in (rsa_source or merged),
        "include_gdpr_flag": js_variable(merged, "INCLUDE_LOGIN_GDPR_ENCRYPT") == "1",
        "no_oaep": not re.search(r"encryptOAEP", encryption or merged),
    }
    if is_gcm:
        checks.update({
            "gcm_encrypt": bool(re.search(r"\bencryptGCM\b", merged)),
            "gcm_decrypt": bool(re.search(r"\bdecryptGCM\b", merged)),
            "proxy_tag": bool(re.search(r"""["']tag=["']""", proxy)),
        })
    else:
        checks.update({
            "aes_cbc": "CryptoJS.mode.CBC" in encryption,
            "pkcs7": "CryptoJS.pad.Pkcs7" in encryption,
        })

    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        if debug:
            print(f"[debug] Modo detectado: {cipher_mode}", file=sys.stderr)
            print(f"[debug] Checks de login fallidos: {failed}", file=sys.stderr)
            print(f"[debug] Scripts cargados: {sorted(sources.keys())}", file=sys.stderr)
        raise RouterError(
            "Firmware de login no compatible: no coincide con el protocolo "
            "AES-CBC/AES-GCM + RSA-nopadding verificado. No se han enviado credenciales."
        )
    return gdpr_endpoint, cipher_mode


class SessionCipher:
    def __init__(self, crypto, modulus, exponent, seq, username, password, mode="cbc"):
        if mode not in ("cbc", "gcm"):
            raise RouterError(f"Modo de cifrado de sesión no compatible ({mode}).")
        if (not re.fullmatch(r"[0-9a-fA-F]{126,512}", modulus)
                or not re.fullmatch(r"[0-9a-fA-F]{1,8}", exponent)
                or not re.fullmatch(r"\d{1,12}", seq)):
            raise RouterError("Parámetros RSA/secuencia no compatibles.")
        self.n, self.e, self.seq = int(modulus, 16), int(exponent, 16), int(seq)
        bits = self.n.bit_length()
        if 497 <= bits <= 512:
            self.block_size = 64
        elif 1009 <= bits <= 1024:
            self.block_size = 128
        elif 2033 <= bits <= 2048:
            self.block_size = 256
        else:
            raise RouterError(f"Tamaño de clave RSA no compatible ({bits} bits).")
        if self.e < 3 or self.e % 2 == 0:
            raise RouterError("Exponente RSA no compatible.")
        self.crypto = crypto
        self.mode = mode
        if mode == "gcm":
            self.key = secrets.token_bytes(16)
            self.iv = secrets.token_bytes(12)
            self.key_param = base64.b64encode(self.key).decode("ascii")
            self.iv_param = base64.b64encode(self.iv).decode("ascii")
        else:
            self.key = "".join(secrets.choice("0123456789") for _ in range(16)).encode("ascii")
            self.iv = "".join(secrets.choice("0123456789") for _ in range(16)).encode("ascii")
            self.key_param = self.key.decode("ascii")
            self.iv_param = self.iv.decode("ascii")
        self.hash = md5((username + password).encode("utf-8")).hex()

    def encrypt(self, data, login=False):
        raw = data.encode("utf-8")
        if self.mode == "gcm":
            ciphertext, tag = self.crypto.aes_gcm_encrypt(self.key, self.iv, raw)
            encoded = base64.b64encode(ciphertext).decode("ascii")
            tag_b64 = base64.b64encode(tag).decode("ascii")
        else:
            pad = 16 - len(raw) % 16
            encoded = base64.b64encode(
                self.crypto.aes(self.key, self.iv, raw + bytes([pad]) * pad)
            ).decode("ascii")
            tag_b64 = None
        message = f"h={self.hash}&s={self.seq + len(encoded)}"
        if login:
            message = f"key={self.key_param}&iv={self.iv_param}&" + message
        sig_raw = message.encode("ascii")
        signature = ""
        for offset in range(0, len(sig_raw), self.block_size):
            block = sig_raw[offset:offset + self.block_size].ljust(self.block_size, b"\0")
            number = int.from_bytes(block, "big")
            if number >= self.n:
                raise RouterError("Bloque de firma RSA inválido.")
            signature += pow(number, self.e, self.n).to_bytes(self.block_size, "big").hex()
        if self.mode == "gcm":
            return f"sign={signature}\r\ndata={encoded}\r\ntag={tag_b64}\r\n".encode("ascii")
        return f"sign={signature}\r\ndata={encoded}\r\n".encode("ascii")

    def decrypt(self, data, debug=False):
        cleaned = re.sub(rb"\s+", b"", data)
        if not cleaned:
            if debug:
                print("[debug] decrypt: respuesta vacía (0 bytes)", file=sys.stderr)
            raise RouterError("Respuesta cifrada vacía del router.")
        try:
            if self.mode == "gcm" and b"=" in cleaned.rstrip(b"="):
                parts = re.findall(rb"[A-Za-z0-9+/]+={0,2}", cleaned)
                if not parts or b"".join(parts) != cleaned:
                    raise ValueError("segmentos Base64 concatenados inválidos")
                raw = b"".join(base64.b64decode(part, validate=True) for part in parts)
            else:
                raw = base64.b64decode(cleaned, validate=True)
        except ValueError:
            if debug:
                snippet = data[:120].decode("utf-8", "replace").replace("\r", "\\r").replace("\n", "\\n")
                print(
                    f"[debug] decrypt: no es Base64 válido (len={len(data)}, preview={snippet!r})",
                    file=sys.stderr,
                )
            raise RouterError("Respuesta cifrada no válida; firmware no compatible.") from None
        try:
            if self.mode == "gcm":
                if len(raw) < 16:
                    raise ValueError(f"longitud GCM insuficiente ({len(raw)} bytes)")
                plain = self.crypto.aes_gcm_decrypt(self.key, self.iv, raw[:-16], raw[-16:])
                return plain.decode("utf-8")
            if not raw or len(raw) % 16:
                raise ValueError(f"longitud CBC inválida ({len(raw)} bytes)")
            plain = self.crypto.aes(self.key, self.iv, raw, decrypt=True)
            pad = plain[-1]
            if not 1 <= pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
                raise ValueError("padding PKCS#7 inválido")
            return plain[:-pad].decode("utf-8")
        except (ValueError, UnicodeError) as err:
            if debug:
                print(
                    f"[debug] decrypt ({self.mode}): fallo en descifrado "
                    f"(b64_len={len(cleaned)}, raw_len={len(raw)}, motivo={err})",
                    file=sys.stderr,
                )
            raise RouterError("Respuesta cifrada no válida; firmware no compatible.") from None


class RouterClient:
    def __init__(self, transport, crypto, debug=False):
        self.http, self.crypto = transport, crypto
        self.debug = debug
        self.sources = {}
        self.cipher = None
        self.page = ""
        self.gdpr_endpoint = "/cgi_gdpr?9"
        self.cipher_mode = "cbc"
        self.detected_product_ids = []

    def _dbg(self, msg):
        if self.debug:
            print(f"[debug] {msg}", file=sys.stderr)

    def collect_scripts(self, page, base="/"):
        for reference in ScriptLinks(page).links:
            path = self.http.path(reference, base)
            if path in self.sources:
                continue
            if len(self.sources) >= 64:
                raise RouterError("Demasiados recursos web; firmware no compatible.")
            status, data = self.http.request(path)
            if status == 200:
                self.sources[path] = data.decode("utf-8", "replace")

    def prepare(self):
        self.page = self.http.connect()
        self._dbg(f"Conectado vía {self.http.origin} (legacy_tls={self.http.legacy_tls})")
        self.collect_scripts(self.page)
        self.gdpr_endpoint, self.cipher_mode = validate_login_sources(
            self.page, self.sources, debug=self.debug
        )
        self._dbg(f"Endpoint GDPR verificado: {self.gdpr_endpoint} (modo={self.cipher_mode.upper()})")

    def login(self, username, password, force=False):
        if not username or not password or "\n" in username or "\r" in username:
            raise RouterError("Usuario/contraseña vacíos o usuario no válido.")
        if len(username.encode("utf-8")) > 128 or len(password.encode("utf-8")) > 128:
            raise RouterError("Credenciales demasiado largas para este protocolo.")
        if "/cgi/getBusy" in self.page or any("/cgi/getBusy" in s for s in self.sources.values()):
            busy = self.http.text("/cgi/getBusy", "POST")
            is_logined = js_variable(busy, "isLogined") == "1"
            is_busy = js_variable(busy, "isBusy") == "1"
            self._dbg(f"/cgi/getBusy -> isLogined={int(is_logined)}, isBusy={int(is_busy)}")
            if is_busy:
                raise RouterError("El router está ocupado (isBusy=1). Espera unos segundos y vuelve a ejecutar.")
            if is_logined and not force:
                raise RouterError(
                    "Hay otra sesión abierta (isLogined=1). Ciérrala en el navegador o reintenta con --force."
                )
            if is_logined and force:
                self._dbg("Sesión previa inactiva (isLogined=1, isBusy=0); desplazándola con --force.")
        params = self.http.text("/cgi/getGDPRParm", "POST")
        values = [js_variable(params, key) for key in ("nn", "ee", "seq")]
        if any(v is None for v in values):
            raise RouterError("No se recibieron los parámetros de cifrado esperados.")
        self.cipher = SessionCipher(
            self.crypto, *values, username, password, mode=self.cipher_mode
        )
        self._dbg(f"RSA {self.cipher.block_size * 8} bits + AES-{self.cipher_mode.upper()} inicializado")
        fields = {
            "UserName": base64.b64encode(username.encode("utf-8")).decode("ascii"),
            "Passwd": base64.b64encode(password.encode("utf-8")).decode("ascii"),
            "Action": "1", "stack": "0,0,0,0,0,0", "pstack": "0,0,0,0,0,0",
        }
        request = json.dumps({"data": fields, "operation": "cgi", "oid": "/cgi/login"}, separators=(",", ":"))
        status, response = self.http.request(self.gdpr_endpoint, "POST", self.cipher.encrypt(request, True))
        self._dbg(f"POST {self.gdpr_endpoint} (login) -> HTTP {status}, {len(response)} bytes")
        if status != 200:
            raise RouterError(f"Login rechazado (HTTP {status}); no se reintentará.")
        plain_probe = response.decode("utf-8", "replace")
        if re.search(r"\$\.ret\s*=\s*\d+\s*;", plain_probe):
            self._dbg(f"Respuesta de login recibida sin cifrar: {plain_probe.strip()[:120]!r}")
            result = plain_probe
        else:
            result = self.cipher.decrypt(response, debug=self.debug)
        ret = re.search(r"\$\.ret\s*=\s*(\d+)\s*;", result)
        if not ret:
            raise RouterError("Respuesta de login desconocida; no se reintentará.")
        code = int(ret[1])
        if code == 71233:
            raise RouterError("Usuario o contraseña incorrectos; no se reintentará.")
        if code:
            raise RouterError(f"Login rechazado por el router (código {code}); no se reintentará.")
        self.page = self.http.text("/")
        page_scripts = "\n".join(ScriptLinks(self.page).inline) or self.page
        token = js_variable(page_scripts, "token") or js_variable(page_scripts, "$.tokenid")
        if not token or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", token):
            raise RouterError("No se recibió un TokenID válido tras el login.")
        self.http.token = token
        self.collect_scripts(self.page)

    def dm_get(self, oid, names):
        allowed = {
            "DEV2_DEV_INFO": {
                "modelName", "X_TP_DevModelVersion", "X_TP_BuildDate", "X_TP_BuildTime",
                "X_TP_ProductID", "hardwareVersion", "softwareVersion",
            },
            "DEV2_SYS_CFG": {"signStatus"},
        }
        if oid not in allowed or not set(names) <= allowed[oid]:
            raise RouterError("Consulta de metadatos no permitida.")
        fields = {"stack": "0,0,0,0,0,0", "pstack": "0,0,0,0,0,0"}
        fields.update({name: "" for name in names})
        request = json.dumps({"data": fields, "operation": "go", "oid": oid}, separators=(",", ":"))
        status, raw = self.http.request(self.gdpr_endpoint, "POST", self.cipher.encrypt(request))
        if status != 200:
            raise RouterError(f"No se pudieron leer los metadatos del backup (HTTP {status}).")
        try:
            result = json.loads(self.cipher.decrypt(raw, debug=self.debug))
        except ValueError:
            raise RouterError("Metadatos de backup no compatibles.") from None
        if not isinstance(result, dict) or result.get("errorcode", 0) not in (0, "0"):
            raise RouterError("El router rechazó la lectura de los metadatos del backup.")
        data = result.get("data")
        if not isinstance(data, dict) or any(not isinstance(data.get(k), (str, int)) for k in names):
            raise RouterError("Faltan metadatos necesarios para calcular el nombre del backup.")
        return {k: str(data[k]) for k in names}

    def discover_product_id(self, docs):
        seen_pids = set()

        def record(source, pid):
            if pid and pid not in seen_pids:
                seen_pids.add(pid)
                self._dbg(f"{source} = {pid} (0x{pid:08x})")
                self.detected_product_ids.append((source, pid))

        try:
            res = self.dm_get("DEV2_DEV_INFO", ("X_TP_ProductID",))
            record("DEV2_DEV_INFO.X_TP_ProductID", parse_product_id(res.get("X_TP_ProductID")))
        except RouterError as err:
            self._dbg(f"X_TP_ProductID no disponible en DEV2_DEV_INFO ({err})")

        merged = "\n".join(docs.values())
        for var in ("X_TP_ProductID", "INCLUDE_PRODUCT_ID", "PRODUCT_ID", "productId"):
            raw = js_variable(merged, var)
            if raw:
                try:
                    record(f"JS:{var}", parse_product_id(raw))
                except RouterError:
                    pass

    def dynamic_backup_path(self, text, docs):
        compact = re.sub(r"\s+", "", _strip_js_line_comments(text))
        has_formula = (
            "X_TP_DevModelVersion" in compact
            and "X_TP_BuildDate" in compact
            and "X_TP_BuildTime" in compact
            and ("_backupcfg" in compact or "/cgi/" in compact)
        )
        if not has_formula:
            return None
        merged = "\n".join(docs.values())
        if js_variable(merged, "INCLUDE_OPTION66") == "0":
            self._dbg("INCLUDE_OPTION66=0; se omite la fórmula dinámica _backupcfg.")
            return None
        root_scripts = "\n".join(ScriptLinks(self.page).inline) or self.page
        if js_variable(root_scripts, "userType") == "Admin" and "_backupcfg" in compact:
            self._dbg("Aviso: userType=Admin detectado; si el formato difiere, usa cuenta user.")
        info = self.dm_get(
            "DEV2_DEV_INFO",
            ("modelName", "X_TP_DevModelVersion", "X_TP_BuildDate", "X_TP_BuildTime"),
        )
        self._dbg(f"DEV2_DEV_INFO = {info}")
        model = re.sub(r"\s+", "", info["modelName"])
        version = info["X_TP_DevModelVersion"].strip()
        if not re.fullmatch(r"[A-Za-z0-9_.()-]{1,80}", model):
            raise RouterError(f"Nombre de modelo no compatible: {model}")
        major_raw = version.split(".", 1)[0].lstrip("vV")
        date, time = info["X_TP_BuildDate"].strip(), info["X_TP_BuildTime"].strip()
        if not all(re.fullmatch(r"\d{1,12}", v) for v in (major_raw, date, time)):
            raise RouterError(
                f"Versión/fecha de compilación no compatibles: ver={version!r} date={date!r} time={time!r}"
            )
        signature_flag = js_variable(merged, "INCLUDE_DIGITAL_SIGNATURE")
        sign = "n"
        if signature_flag == "1":
            try:
                sign = "s" if self.dm_get("DEV2_SYS_CFG", ("signStatus",))["signStatus"] != "0" else "n"
            except RouterError as err:
                self._dbg(f"signStatus no disponible ({err}); se usa 'n'.")
                sign = "n"
        filename = model + "V" + major_raw + date + time + sign
        aginet_flag = js_variable(merged, "INCLUDE_BOOT_AGINETCONFIG")
        if (aginet_flag == "1"
                and "INCLUDE_BOOT_AGINETCONFIG_PLATFORM" in compact
                and "INCLUDE_BOOT_AGINETCONFIG_CONFIGKEY" in compact):
            platform = js_variable(merged, "INCLUDE_BOOT_AGINETCONFIG_PLATFORM")
            key_id = js_variable(merged, "INCLUDE_BOOT_AGINETCONFIG_CONFIGKEY")
            if not all(v and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", v) for v in (platform, key_id)):
                raise RouterError("Faltan sufijos Aginet en los scripts de este firmware.")
            filename += "_" + platform + "_" + key_id
        suffix = "_backupcfg.bin" if "_backupcfg" in compact else ".bin"
        return "/cgi/" + quote(filename + suffix, safe="._-()")

    def backup_paths(self):
        docs = {"/": self.page, **self.sources}
        seen = set(docs)
        for _ in range(4):
            paths = set()
            for base, text in docs.items():
                if "backupConf" in text and "X_TP_BuildDate" in text:
                    dynamic = self.dynamic_backup_path(text, docs)
                    if dynamic:
                        paths.add(dynamic)
                for match in re.finditer(
                    r"""["']([^"'<>\r\n]*?/cgi/[^"'<>\r\n]*?(?:_backupcfg|conf|config)\.bin)["']""",
                    text,
                ):
                    paths.add(self.http.path(match[1], base))
            if paths:
                self.discover_product_id(docs)
                ordered = sorted(
                    paths,
                    key=lambda p: (not p.endswith("_backupcfg.bin"), p),
                )
                self._dbg(f"Rutas de backup candidatas: {ordered}")
                return ordered
            candidates = set()
            if "/main/backNRestore.htm" not in seen:
                candidates.add("/main/backNRestore.htm")
            main_prefix = any(re.search(r"""["']\./main/["']\s*\+""", t) for t in docs.values())
            for base, text in docs.items():
                for match in re.finditer(r"""["']([^"'<> \r\n]+\.(?:js|htm|html))["']""", text):
                    ref = match[1]
                    if not re.search(r"menu|backup|backnrestore|restore|frame", ref, re.I):
                        continue
                    if "/" not in ref and ref.endswith((".htm", ".html")) and main_prefix:
                        ref = "/main/" + ref
                    path = self.http.path(ref, base)
                    if path not in seen:
                        candidates.add(path)
            if not candidates:
                break
            for path in sorted(candidates):
                if len(seen) >= 96:
                    raise RouterError("Demasiadas referencias al buscar la página de backup.")
                seen.add(path)
                status, data = self.http.request(path)
                if status == 200:
                    docs[path] = data.decode("utf-8", "replace")
        self._dbg(f"Páginas exploradas sin encontrar fórmula/ruta de backup: {sorted(seen)}")
        raise RouterError("No se reconoce la ruta/fórmula de backup de este firmware (usa --debug para más detalle).")

    def download_backup(self):
        candidates = self.backup_paths()
        last_status = None
        last_path = None
        for path in candidates:
            status, data = self.http.request(path)
            last_status, last_path = status, path
            if status == 404 and len(candidates) > 1:
                self._dbg(f"HTTP 404 en {path}; probando siguiente candidato literal.")
                continue
            if status in (401, 403):
                raise RouterError("La cuenta no tiene permiso para descargar el backup.")
            if status != 200:
                raise RouterError(f"No se pudo descargar el backup desde {path} (HTTP {status}).")
            if data.lstrip().lower().startswith((b"<!doctype", b"<html", b"<script")):
                raise RouterError("El router devolvió HTML en lugar del backup; sesión o permisos insuficientes.")
            self._dbg(f"Backup descargado de {path} ({len(data)} bytes)")
            return data
        raise RouterError(f"No se pudo descargar el backup desde {last_path} (HTTP {last_status}).")

    def logout(self):
        if not self.http.token or not self.cipher:
            return
        try:
            request = json.dumps({
                "data": {"stack": "0,0,0,0,0,0", "pstack": "0,0,0,0,0,0"},
                "operation": "cgi", "oid": "/cgi/logout",
            }, separators=(",", ":"))
            status, _ = self.http.request(self.gdpr_endpoint, "POST", self.cipher.encrypt(request))
            if status != 200:
                print("No se ha podido confirmar el cierre de sesión.")
        except (RouterError, OSError, http.client.HTTPException):
            print("No se ha podido confirmar el cierre de sesión.")
        finally:
            self.http.cookies.clear()
            self.http.token = None
            self.cipher = None


def parse_args():
    parser = argparse.ArgumentParser(
        description="Lectura local de credenciales TP-Link Aginet (XGB430v Pro / XB232v Pro).",
    )
    parser.add_argument(
        "--product-id",
        help="ProductID manual de 32 bits (decimal o hex 0x...) para derivar la clave DES.",
    )
    parser.add_argument(
        "--file",
        help="Descifra un backup .bin local en lugar de conectarse al router.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Muestra trazas de diagnóstico no sensibles por stderr.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Desplaza una sesión abierta inactiva (isLogined=1, isBusy=0).",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    crypto = check_requirements()
    manual_pids = []
    if args.product_id:
        pid = parse_product_id(args.product_id)
        if pid is None:
            raise RouterError("Formato de --product-id no válido (usa decimal o 0xXXXXXXXX).")
        manual_pids.append(("CLI --product-id", pid))

    if args.file:
        try:
            with open(args.file, "rb") as fh:
                backup = fh.read(MAX_RESPONSE + 1)
        except OSError as err:
            raise RouterError(
                f"No se pudo leer '{args.file}': {err.strerror or type(err).__name__}."
            ) from None
        if len(backup) > MAX_RESPONSE:
            raise RouterError("Archivo de backup superior al límite de seguridad.")
        xml = decrypt_backup(backup, crypto, product_ids=manual_pids, debug=args.debug)
        root = parse_config(xml)
        groups = credential_groups(root)
        del backup, xml, root
        print_credentials(groups)
        return

    print("TP-Link Aginet (XGB430v Pro / XB232v Pro) — lectura local, sin guardar archivos.")
    address = input("IP del router: ").strip()
    transport = RouterHTTP(address, debug=args.debug)
    client = RouterClient(transport, crypto, debug=args.debug)
    print("Comprobando el protocolo de acceso del router...")
    client.prepare()
    if transport.scheme == "http":
        print("Aviso: HTTPS no disponible; usando HTTP sin TLS en la red local.")
    username = input("Usuario: ").strip()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass("Contraseña: ")
        except getpass.GetPassWarning:
            raise RouterError("No hay terminal seguro para getpass. Abre una consola interactiva.") from None
    print("Iniciando sesión...")
    try:
        client.login(username, password, force=args.force)
        # Nota: `del password` solo borra la referencia Python, no sobrescribe la
        # memoria subyacente (los str son inmutables); es un borrado best-effort,
        # no una garantía criptográfica de borrado seguro.
        del password
        print("Descargando y verificando el backup en memoria...")
        backup = client.download_backup()
        xml = decrypt_backup(
            backup, crypto,
            product_ids=manual_pids + client.detected_product_ids,
            debug=args.debug,
        )
        root = parse_config(xml)
        groups = credential_groups(root)
        del backup, xml, root
        print_credentials(groups)
    finally:
        client.logout()


def run():
    try:
        main()
        return 0
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.")
        return 130
    except RouterError as error:
        print(f"\nError: {error}", file=sys.stderr)
        return 1
    except (OSError, ssl.SSLError, http.client.HTTPException) as error:
        print(f"\nError de conexión ({type(error).__name__}). Comprueba la red y el acceso web.",
              file=sys.stderr)
        return 1
    except Exception as error:
        print(f"\nError inesperado ({type(error).__name__}); operación cancelada sin guardar datos.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(run())