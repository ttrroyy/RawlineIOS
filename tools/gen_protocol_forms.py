"""Generates App/ProtocolForms.swift from RawlineMobile's per-protocol preference screens.

Usage: py -3 -I forms.py <mobile res dir> <mobile ui/profile dir> <sing-box option dir> <out.swift>

Every screen keeps Android's order, sections and Russian titles; each field is bound to the JSON path
of the outbound the iOS editor shows (sing-box outbound, or Xray outbound for xray_vless). Fields with no
such path on iOS are left out.
"""
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

RES, UI, OPTION, OUT = sys.argv[1:5]
A = '{http://schemas.android.com/apk/res-auto}'
ANDROID = '{http://schemas.android.com/apk/res/android}'


def load_strings(folder):
    strings, arrays = {}, {}
    for f in glob.glob(os.path.join(RES, folder, '*.xml')):
        try:
            root = ET.parse(f).getroot()
        except ET.ParseError:
            continue
        for e in root:
            name = e.get('name')
            if not name:
                continue
            if e.tag == 'string':
                strings[name] = ''.join(e.itertext())
            elif e.tag in ('string-array', 'array'):
                arrays[name] = [''.join(i.itertext()) for i in e.findall('item')]
    return strings, arrays


base_s, base_a = load_strings('values')
ru_s, ru_a = load_strings('values-ru')


def unescape(t):
    return t.replace("\\'", "'").replace('\\"', '"').replace('\\n', ' ').strip()


def string(ref):
    if not ref:
        return ''
    if ref.startswith('@string/'):
        k = ref[8:]
        return unescape(ru_s.get(k, base_s.get(k, k)))
    return unescape(ref)


def array(ref, values=False):
    if not ref or not ref.startswith('@array/'):
        return None
    k = ref[7:]
    if values:
        items = base_a.get(k, ru_a.get(k))
    else:
        items = ru_a.get(k, base_a.get(k))
    if items is None:
        return None
    out = []
    for i in items:
        i = i.strip()
        if i.startswith('@string/'):
            i = string(i)
        out.append(unescape(i))
    return out


tags = set()
for f in glob.glob(os.path.join(OPTION, '*.go')):
    tags.update(re.findall(r'json:"([a-z0-9_]+)', open(f, encoding='utf-8').read()))

kotlin = ''
for f in glob.glob(os.path.join(UI, '*.kt')):
    kotlin += open(f, encoding='utf-8').read()
ints = set(re.findall(r'\bint\("([^"]+)"', kotlin)) | set(re.findall(r'(?:numberInput|portInput)\("([^"]+)"', kotlin))
ints = {i.replace('$prefix', 'tls') for i in ints} | {i.replace('$prefix', 'transport') for i in ints} | \
    {i.replace('$prefix', 'multiplex') for i in ints}
bools = set(re.findall(r'\bbool\("([^"]+)"', kotlin))

LISTS = {'tls.alpn', 'tls.certificate', 'tls.ech.config', 'server_ports', 'tls.cipher_suites', 'tls.curve_preferences',
         'peers.0.allowed_ips', 'address', 'peers.0.reserved', 'tls.certificate_public_key_sha256', 'tls.certificate_sha256'}
RENAMED = {
    'serverPort': 'server_port',
    'tls.utls.fingerPrint': 'tls.utls.fingerprint',
    'tls.ech.queryTarget': 'tls.ech.query_server_name',
    'peer.address': 'peers.0.address',
    'peer.port': 'peers.0.port',
    'peer.public_key': 'peers.0.public_key',
    'peer.pre_shared_key': 'peers.0.pre_shared_key',
    'peer.persistent_keepalive': 'peers.0.persistent_keepalive_interval',
    'peer.reserved': 'peers.0.reserved',
    'peer_public_key': 'peer_public_key',
    'ss_method': 'method', 'ss_password': 'password',
    'obfs_type': 'obfs.type',
}
SKIP = {'name', 'serverRawJson', 'warpGenerate', 'subscriptionLink', 'advancedToggle', 'amneziaQuicSignature',
        'transport.headers', 'tls.tls_tricks', 'protocol_version', 'multiplex.mode'}


def xray_path(key):
    """Android's XrayVless keys on the iOS Xray outbound (settings.* flat, streamSettings.*Settings)."""
    flat = {'server': 'settings.address', 'serverPort': 'settings.port', 'uuid': 'settings.id',
            'flow': 'settings.flow', 'encryption': 'settings.encryption'}
    if key in flat:
        return flat[key]
    if key.startswith('multiplex.'):
        return 'mux.' + key[10:]
    if not key.startswith('streamSetting.'):
        return None
    rest = key[len('streamSetting.'):]
    head, _, tail = rest.partition('.')
    if not tail:
        return 'streamSettings.' + head
    return 'streamSettings.' + head + 'Settings.' + tail


def singbox_path(key):
    if key in SKIP or key.startswith('realm'):
        return None
    if key in RENAMED:
        return RENAMED[key]
    if key.startswith('dial.'):
        key = key[5:]
    if key.startswith('quic.'):
        return None
    leaf = key.split('.')[-1]
    return key if leaf in tags else None


# Fields one screen keeps elsewhere in the iOS JSON: AmneziaWG's in its own object, the obfuscator's as one.
AWG = ['jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5',
       'header_protection_key', 'content_padding_addition', 'rekey_after_time', 'rekey_timeout', 'reject_after_time',
       'keepalive_timeout', 'max_handshake_attempts', 'random_trailers', 'disable_cookies']
SCREEN_PATHS = {
    'wireguard': {**{k: 'amnezia_wg.' + k for k in AWG}, 'obfs_key': 'obfs.key', 'obfs_masking': 'obfs.masking',
                  'obfs_obfuscate_bytes': 'obfs.obfuscate_bytes', 'obfs_media_ssrc': 'obfs.media_ssrc'},
}
ints.update({'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4'})

SCREENS = ['standard_v2ray', 'xray_vless', 'shadowsocks', 'shadowsocksr', 'socks', 'http', 'hysteria', 'tuic', 'juicity',
           'anytls', 'shadowtls', 'ssh', 'naive', 'mieru', 'snell', 'sudoku', 'wireguard', 'trusttunnel', 'masque', 'dnstt',
           'masterdns', 'direct', 'openvpn', 'openconnect']


def kind_of(el, key, path):
    tag = el.tag.split('}')[-1]
    if tag == 'SwitchPreference' or key in bools:
        return '.toggle', None
    if tag.endswith('SimpleMenuPreference') or tag == 'ListPreference':
        labels = array(el.get(A + 'entries'))
        values = array(el.get(A + 'entryValues'), values=True) or labels
        if labels and values and len(labels) == len(values):
            return '.choice', list(zip(labels, values))
        return '.text', None
    if path in LISTS:
        return '.list', None
    if key in ints:
        return '.number', None
    if 'password_dialog' in (el.get(A + 'dialogLayout') or '') or 'password' in key or 'private_key' in key \
            or key.endswith('secret') or 'Secret' in key or key in ('psk', 'auth'):
        return '.secret', None
    return '.text', None


def swift(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'


lines = ['// Generated by gen/forms.py from RawlineMobile res/xml/*_preferences.xml: do not edit by hand.',
         '// Each screen keeps Android\'s sections, order and Russian titles; fields without a JSON path on iOS are left out.',
         '', 'extension ProtocolForms {', '    static let screens: [String: [Section]] = [']
for screen in SCREENS:
    f = os.path.join(RES, 'xml', screen + '_preferences.xml')
    root = ET.parse(f).getroot()
    xray = screen == 'xray_vless'
    sections = []
    seen = set()

    def walk(node, title):
        fields = []
        for el in node:
            tag = el.tag.split('}')[-1]
            if tag == 'PreferenceCategory':
                if fields:
                    sections.append((title, fields))
                    fields = []
                walk(el, string(el.get(A + 'title')))
                continue
            key = el.get(A + 'key')
            if not key or tag == 'Preference':
                continue
            path = xray_path(key) if xray else SCREEN_PATHS.get(screen, {}).get(key) or singbox_path(key)
            if not path or key in seen:
                continue
            seen.add(key)
            kind, options = kind_of(el, key, path)
            fields.append((key, path, string(el.get(A + 'title')), kind, options, el.get(A + 'defaultValue')))
        if fields:
            sections.append((title, fields))

    walk(root, '')
    lines.append(f'        {swift(screen)}: [')
    for title, fields in sections:
        lines.append(f'            Section(title: {swift(title)}, fields: [')
        for key, path, title_, kind, options, default in fields:
            opts = ''
            if options:
                opts = ', options: [' + ', '.join(f'({swift(l)}, {swift(v)})' for l, v in options) + ']'
            dflt = f', fallback: {swift(default)}' if default not in (None, '') else ''
            lines.append(f'                Field(key: {swift(key)}, path: {swift(path)}, title: {swift(title_)}, kind: {kind}{opts}{dflt}),')
        lines.append('            ]),')
    lines.append('        ],')
lines += ['    ]', '}', '']
open(OUT, 'w', encoding='utf-8', newline='\n').write('\n'.join(lines))
print('screens', len(SCREENS), 'fields', sum(l.count('Field(key') for l in lines))
