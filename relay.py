import base64
import collections
import ctypes
import gzip
import hashlib
import http.client
import json
import os
import re
import select
import socket
import ssl
import string
import struct
import sys
import threading
import time
import zlib

UPSTREAM_HOST = 'public-ubiservices.ubi.com'
UPSTREAM_NAMES = ('public-ubiservices.ubi.com', 'public-ubiservices.ubi.cn')
REDIRECT_IP = '127.0.0.53'
PORT = 443

ROOT = os.path.dirname(os.path.abspath(__file__))
STORE_DIR = os.path.join(ROOT, 'd')
CACHE_FILE = os.path.join(ROOT, 'c.bin')
# A 32-bit build on 64-bit Windows gets System32 redirected to SysWOW64, which
# has no drivers\etc at all - every open then fails as "file not found" while
# the real table sits untouched and the game keeps talking to Ubisoft. The
# Sysnative alias is the same folder without the redirection applied.
_WOW64 = bool(os.environ.get('PROCESSOR_ARCHITEW6432')) and \
    os.environ.get('PROCESSOR_ARCHITECTURE', '').lower() != 'amd64'


def _hosts_path() -> str:
    root = os.environ.get('SystemRoot', 'C:\\Windows')
    plain = os.path.join(root, 'System32', 'drivers', 'etc', 'hosts')
    if not _WOW64:
        return plain
    try:
        if os.path.isdir(os.path.join(root, 'Sysnative', 'drivers', 'etc')):
            return os.path.join(root, 'Sysnative', 'drivers', 'etc', 'hosts')
    except OSError:
        pass
    return plain


HOSTS_PATH = _hosts_path()
HOSTS_DIR = os.path.dirname(HOSTS_PATH)
HOSTS_LINE = '%s %s' % (REDIRECT_IP, UPSTREAM_HOST)

# Every real Windows hosts file starts with these two entries. A machine whose
# hosts file was deleted (privacy tools, aggressive AV, broken restore) must get
# a working one back, not an empty file, or name resolution changes behaviour.
HOSTS_SEED = ('# Copyright (c) 1993-2009 Microsoft Corp.' + chr(13) + chr(10) +
              '#' + chr(13) + chr(10) +
              '# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.' +
              chr(13) + chr(10) + '#' + chr(13) + chr(10) +
              '127.0.0.1       localhost' + chr(13) + chr(10) +
              '::1             localhost' + chr(13) + chr(10))

HOP = frozenset({'te', 'trailer', 'upgrade', 'connection', 'keep-alive',
                 'transfer-encoding', 'proxy-authenticate', 'proxy-authorization'})
STRIP_KINDS = ('battlepass', 'lootcrate', 'bundles', 'voucher', 'migrationstep',
               'flatdiscount', 'currencytoken', 'charactertoken', 'freegifttoken',
               'token', 'tier', 'subscription')
KEEP_KINDS = frozenset({'charm', 'paragon', 'character', 'droneskin', 'operators',
                        'gadgetskin', 'weaponskin', 'characterset', 'mvpanimation',
                        'weapon_skins', 'operatormastery', 'characteruniform',
                        'characterheadgear', 'operatorcardbadge', 'operatorvideocard',
                        'operatorcardportrait', 'weaponattachmentskin',
                        'playercustomizeavatar', 'operatorcardbackground',
                        'weapon_skins_universal', 'weapon_charms_universal',
                        'weaponattachmentskinset'})

GAME_DIR_NAME = "Tom Clancy's Rainbow Six Siege"
SHOP_RELATIVE = os.path.join('download', 'shop', 'items')
SKIP_INSTALLS = ('throwbacklauncher', 'throwback-launcher', 'throwback launcher')
GAME_NAMES = ('RainbowSix.exe', 'RainbowSix_DX11.exe', 'RainbowSix_Vulkan.exe')

MAX_HEAD = 65536
MAX_BODY = 67108864
MAX_INFLATE = 134217728
GZIP_MAGIC = bytes([0x1f, 0x8b])
MAX_PAGE = 5000
MAX_CLIENTS = 32
TRACE = False
CATALOG_DIR = None

# Live counters the launcher polls to explain a silent capture.
STATS = {'connects': 0, 'tls_fail': 0, 'requests': 0, 'inventory': 0,
         'stored': 0, 'refused': 0, 'other': 0}


def stats_reset() -> None:
    for key in STATS:
        STATS[key] = 0

ON_SERVED = None
ON_MISMATCH = None

_SEEN = set()
_SEEN_LOCK = threading.Lock()

SINK = None
FILE = None

# Ring buffer so a stuck run can be inspected from outside without TRACE.
RECENT = collections.deque(maxlen=80)


def log(message: str) -> None:
    line = '%s %s' % (time.strftime('%H:%M:%S'), message)
    RECENT.append(line)
    if FILE:
        try:
            with open(FILE, 'a', encoding='utf-8', errors='replace') as handle:
                handle.write(line + chr(10))
            return
        except Exception:
            pass
    if SINK is not None:
        try:
            SINK(line)
            return
        except Exception:
            pass
    sys.stdout.write(line + chr(10))
    sys.stdout.flush()

def redact(text: str) -> str:
    if '?' not in text:
        return text[:200]
    head, _, query = text.partition('?')
    parts = []
    for pair in query.split('&'):
        name, sep, value = pair.partition('=')
        lowered = name.lower()
        if any(word in lowered for word in ('token', 'session', 'auth', 'key', 'ticket', 'secret')):
            value = '***'
        parts.append('%s=%s' % (name, value[:32]) if sep else name)
    return (head + '?' + '&'.join(parts))[:240]

def wanted(kind: str, mode: str) -> bool:
    lowered = kind.lower()
    if mode == 'all':
        return True
    if mode == 'safe':
        return lowered in KEEP_KINDS
    return not any(word in lowered for word in STRIP_KINDS)

def query_value(path: str, key: str) -> str:
    query = path.split('?', 1)[1] if '?' in path else ''
    for pair in query.split('&'):
        name, _, value = pair.partition('=')
        if name.lower() == key:
            return value
    return ''

def page_window(path: str) -> tuple[int, int]:
    try:
        offset = max(0, int(query_value(path, 'offset')))
    except ValueError:
        offset = 0
    try:
        limit = int(query_value(path, 'limit'))
    except ValueError:
        limit = MAX_PAGE
    if limit <= 0 or limit > MAX_PAGE:
        limit = MAX_PAGE
    return offset, limit

_ID_IN_ROUTE = re.compile(r'/profiles/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/inventory', re.I)
_ID_ANY = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)

def account_in_route(path: str) -> str:
    found = _ID_IN_ROUTE.search(path.split('?', 1)[0])
    return found.group(1).lower() if found else ''

def account_in_name(path: str) -> str:
    found = _ID_ANY.search(os.path.basename(path or ''))
    return found.group(0).lower() if found else ''

def is_route(method: str, path: str, spaces: set, wide: bool = False) -> bool:
    if method != 'GET':
        return False
    target = path.split('?', 1)[0].lower()
    if not target.endswith('/inventory'):
        return False
    for decoy in ('/inventorytransactions', '/inventoryreserves', '/inventoryinstances'):
        if decoy in target:
            return False
    # Targeted ownership probes (itemIds=...) are what the clearance-level
    # reconciliation and rewards/validate_level rely on. Faking them claims you
    # already own every level reward, so the server computes a zero XP delta and
    # you stay pinned at your entry level. Let those probes reach Ubisoft so the
    # real reward delta computes; the bulk locker listing (no itemIds) is still faked.
    if query_value(path, 'itemids'):
        return False
    if wide:
        return True
    space = query_value(path, 'spaceid').lower()
    return not space or space in spaces

def drive_letters() -> list:
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
    except Exception:
        return ['C']
    letters = []
    for index in range(26):
        if not mask & (1 << index):
            continue
        letter = string.ascii_uppercase[index]
        try:
            kind = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p('%s:\\' % letter))
        except Exception:
            continue
        if kind in (2, 3):
            letters.append(letter)
    return letters

def skip_install(path: str) -> bool:
    try:
        lowered = os.path.normcase(os.path.abspath(path)).replace('/', '\\')
    except Exception:
        lowered = (path or '').lower()
    return any(marker in lowered for marker in SKIP_INSTALLS)

def exe_hint() -> str:
    for name in ('SIEGE_EXE',):
        hint = os.environ.get(name)
        if hint and os.path.isfile(hint):
            return hint
    return ''

def game_roots() -> list:
    roots = []
    try:
        import winreg
    except ImportError:
        winreg = None
    if winreg is not None:
        for hive, key in ((winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\WOW6432Node\\Ubisoft\\Ubisoft Game Launcher'),
                          (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Ubisoft\\Ubisoft Game Launcher'),
                          (winreg.HKEY_CURRENT_USER, 'SOFTWARE\\Ubisoft\\Ubisoft Game Launcher')):
            try:
                with winreg.OpenKey(hive, key) as handle:
                    value, _ = winreg.QueryValueEx(handle, 'InstallDir')
            except OSError:
                continue
            if value:
                roots.append(os.path.join(value, 'games'))
    for drive in drive_letters():
        for base in ('Program Files (x86)', 'Program Files', 'Games'):
            roots.append(os.path.join('%s:\\' % drive, base, 'Ubisoft',
                                      'Ubisoft Game Launcher', 'games'))
    return [root for root in roots if not skip_install(root)]

def steam_roots() -> list:
    roots = []
    candidates = []
    for variable in ('ProgramFiles(x86)', 'ProgramFiles'):
        base = os.environ.get(variable)
        if base:
            candidates.append(os.path.join(base, 'Steam'))
    for drive in drive_letters():
        candidates.append('%s:\\Steam' % drive)
        candidates.append('%s:\\SteamLibrary' % drive)
    seen = set()
    for steam in candidates:
        key = steam.lower()
        if key in seen or not os.path.isdir(steam):
            continue
        seen.add(key)
        roots.append(steam)
        manifest = os.path.join(steam, 'steamapps', 'libraryfolders.vdf')
        try:
            with open(manifest, 'r', encoding='utf-8', errors='replace') as handle:
                text = handle.read()
        except OSError:
            continue
        for match in re.finditer('"path"\\s+"([^"]+)"', text):
            library = match.group(1).replace('\\\\', '\\')
            if library.lower() in seen or not os.path.isdir(library):
                continue
            seen.add(library.lower())
            roots.append(library)
    return roots

def catalog_candidates() -> list:
    paths = []
    hint = exe_hint()
    if hint:
        folder = os.path.dirname(hint)
        for _ in range(3):
            paths.append(os.path.join(folder, SHOP_RELATIVE))
            parent = os.path.dirname(folder)
            if parent == folder:
                break
            folder = parent
    for root in steam_roots():
        paths.append(os.path.join(root, 'steamapps', 'common', GAME_DIR_NAME, SHOP_RELATIVE))
    for root in game_roots():
        paths.append(os.path.join(root, GAME_DIR_NAME, SHOP_RELATIVE))
    return paths

def catalog_path() -> str:
    override = CATALOG_DIR or os.environ.get('SIEGE_SHOP_DIR')
    if override:
        if skip_install(override):
            raise RuntimeError('refusing a path inside an excluded install')
        for candidate in (override, os.path.join(override, SHOP_RELATIVE)):
            if os.path.isfile(os.path.join(candidate, 'content')):
                return candidate
        raise RuntimeError('catalog directory holds no content file: %s' % override)
    tried = []
    for candidate in catalog_candidates():
        if candidate in tried:
            continue
        tried.append(candidate)
        if skip_install(candidate) or not os.path.isfile(os.path.join(candidate, 'content')):
            continue
        return candidate
    detail = ', '.join(tried[:3]) if tried else 'no install located'
    raise RuntimeError('shop cache not found (looked in: %s)' % detail)

def _inflate_bounded(blob: bytes) -> bytes:
    engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = engine.decompress(blob, MAX_INFLATE)
    if engine.unconsumed_tail:
        raise RuntimeError('catalog expands past the safe limit')
    return out

def read_catalog(path: str) -> dict:
    with open(os.path.join(path, 'content'), 'rb') as handle:
        compressed = base64.b64decode(handle.read()[:MAX_BODY])
    try:
        with open(os.path.join(path, 'hash'), 'r', encoding='ascii') as handle:
            expected = handle.read().strip().lower()
    except OSError:
        expected = ''
    digest = hashlib.sha256(compressed).hexdigest()
    if expected and digest != expected:
        raise RuntimeError('shop cache failed its own integrity check')
    return json.loads(_inflate_bounded(compressed).decode('utf-8'))

def _rows(entries, mode: str, stamp: str) -> tuple:
    items = []
    spaces = set()
    for entry in entries:
        item_id = str(entry.get('itemId') or '')
        if not item_id:
            continue
        space = (entry.get('spaceId') or '').lower()
        if space:
            spaces.add(space)
        if not wanted((entry.get('type') or ''), mode):
            continue
        items.append({'itemId': item_id.lower(), 'quantity': 1,
                      'lastModified': entry.get('lastModified') or stamp,
                      'expirationDate': None, 'expirationDetails': None})
    return items, spaces

def build_catalog(mode: str) -> tuple:
    path = catalog_path()
    document = read_catalog(path)
    stamp = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime()) + '.000Z'
    items, spaces = _rows(document.get('items') or [], mode, stamp)
    log('catalog build: %d rows, %d spaces' % (len(items), len(spaces)))
    return items, spaces

# The game shoots at /inventory, /inventory/primarystore and
# /inventory/rulesexecution in whatever order it likes. All three are capture
# candidates; ignoring the variants left the launcher spinning on a reply it
# had already stored.
INVENTORY_STORES = ('_inventory.rec', '_inventory_primarystore.rec',
                    '_inventory_rulesexecution.rec')


def is_main_store(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.endswith(end) for end in INVENTORY_STORES)


def stored_files(only_main: bool = True) -> list:
    if not os.path.isdir(STORE_DIR):
        return []
    rows = []
    for name in os.listdir(STORE_DIR):
        if not name.endswith('.rec'):
            continue
        if only_main and not is_main_store(name) and not name.startswith('base_'):
            continue
        path = os.path.join(STORE_DIR, name)
        try:
            rows.append((os.path.getmtime(path), os.path.getsize(path), path))
        except OSError:
            continue
    return rows

def newest_store() -> str:
    rows = stored_files()
    if not rows:
        return ''
    return max(rows)[2]

def build_real(mode: str, extras: int, base_file: str = None) -> tuple:
    path = base_file or newest_store()
    if not path or not os.path.isfile(path):
        raise RuntimeError('no stored reply to build from')
    with open(path, 'rb') as handle:
        items = json.load(handle).get('items') or []
    owned = {str(item.get('itemId', '')).lower() for item in items}
    log('base: %d owned rows from %s' % (len(owned), os.path.basename(path)))
    if extras <= 0:
        return items, set()
    document = read_catalog(catalog_path())
    stamp = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime()) + '.000Z'
    spaces = set()
    added = 0
    for entry in document.get('items') or []:
        space = (entry.get('spaceId') or '').lower()
        if space:
            spaces.add(space)
        item_id = str(entry.get('itemId') or '').lower()
        if not item_id or item_id in owned:
            continue
        if not wanted((entry.get('type') or ''), mode):
            continue
        items.append({'itemId': item_id, 'quantity': 1,
                      'lastModified': entry.get('lastModified') or stamp,
                      'expirationDate': None, 'expirationDetails': None})
        added += 1
        if added >= min(extras, 40000):
            break
    log('base: +%d rows = %d total' % (added, len(items)))
    return items, spaces

def dump_rows(items: list, offset: int, paging: str, path: str) -> tuple:
    if paging == 'honour':
        start, limit = page_window(path)
        return items[start:start + limit]
    return items if offset == 0 else []

def encode_rows(items: list) -> bytes:
    return json.dumps({'items': items}, separators=(',', ':')).encode('utf-8')

RESOLVERS = ('8.8.8.8', '1.1.1.1', '9.9.9.9')
_RESOLVED = {}
_RESOLVED_LOCK = threading.Lock()

def _skip_name(data: bytes, offset: int) -> int:
    while offset < len(data) and data[offset]:
        if data[offset] & 0xC0 == 0xC0:
            return offset + 2
        offset += data[offset] + 1
    return offset + 1

def _parse_a(data: bytes, identifier: int) -> list:
    if len(data) < 12 or struct.unpack('>H', data[:2])[0] != identifier:
        return []
    flags = struct.unpack('>H', data[2:4])[0]
    if flags & 15 or flags & 512:
        return []
    answers = struct.unpack('>H', data[6:8])[0]
    try:
        offset = _skip_name(data, 12) + 4
    except IndexError:
        return []
    found = []
    for _ in range(min(answers, 32)):
        try:
            offset = _skip_name(data, offset)
            if offset + 10 > len(data):
                return found
            rtype, _, _, length = struct.unpack('>HHIH', data[offset:offset + 10])
            offset += 10
            if offset + length > len(data):
                return found
            if rtype == 1 and length == 4:
                found.append('.'.join(str(byte) for byte in data[offset:offset + 4]))
            offset += length
        except IndexError:
            return found
    return found

def _ask(host: str, server: str, over_tcp: bool = False) -> list:
    identifier = int.from_bytes(os.urandom(2), 'big')
    question = b''.join(bytes([len(part)]) + part.encode('ascii') for part in host.split('.')) + b'\x00'
    packet = struct.pack('>HHHHHH', identifier, 256, 1, 0, 0, 0) + question + struct.pack('>HH', 1, 1)
    kind = socket.SOCK_STREAM if over_tcp else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(3.0)
        if not over_tcp:
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
            return _parse_a(data, identifier)
        sock.connect((server, 53))
        sock.sendall(struct.pack('>H', len(packet)) + packet)
        head = sock.recv(2)
        if len(head) < 2:
            return []
        wanted_len = struct.unpack('>H', head)[0]
        data = b''
        while len(data) < min(wanted_len, 8192):
            chunk = sock.recv(min(8192, wanted_len - len(data)))
            if not chunk:
                break
            data += chunk
    return _parse_a(data, identifier)

def system_address(host: str) -> str:
    try:
        answers = socket.getaddrinfo(host, PORT, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return ''
    for family, _, _, _, sockaddr in answers:
        if family == socket.AF_INET and not sockaddr[0].startswith('127.'):
            return sockaddr[0]
    return ''

def remember(host: str, address: str) -> str:
    with _RESOLVED_LOCK:
        _RESOLVED[host] = (time.time(), address)
    return address

def prime(host: str = UPSTREAM_HOST) -> str:
    address = system_address(host)
    return remember(host, address) if address else ''

def upstream_address(host: str) -> str:
    with _RESOLVED_LOCK:
        cached = _RESOLVED.get(host)
        if cached and time.time() - cached[0] < 120:
            return cached[1]
    for server in RESOLVERS:
        for over_tcp in (False, True):
            try:
                found = _ask(host, server, over_tcp)
            except OSError:
                continue
            if found:
                return remember(host, found[0])
    address = system_address(host)
    if address:
        return remember(host, address)
    raise RuntimeError('cannot resolve %s' % host)

def _tls_out() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(['http/1.1'])
    return context

_TLS_OUT = _tls_out()
_POOL = threading.local()

class _Channel(http.client.HTTPSConnection):

    def __init__(self, address: str, hostname: str, context: ssl.SSLContext, timeout: float = 30.0):
        super().__init__(address, PORT, context=context, timeout=timeout)
        self._name = hostname
        self._ctx = context

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        raw.settimeout(self.timeout)
        self.sock = self._ctx.wrap_socket(raw, server_hostname=self._name)

def _pool() -> dict:
    table = getattr(_POOL, 'table', None)
    if table is None:
        table = {}
        _POOL.table = table
    return table

def _drop(host: str) -> None:
    holder = _pool().pop(host, None)
    if holder is None:
        return
    try:
        holder.close()
    except Exception:
        pass

def _channel(host: str) -> _Channel:
    table = _pool()
    if host not in table:
        table[host] = _Channel(upstream_address(host), host, _TLS_OUT, timeout=30)
    return table[host]

RETRYABLE = (http.client.HTTPException, ConnectionError, OSError, ssl.SSLError)

def header_ok(name: str, value: str) -> bool:
    return bool(name) and not any(ch in name for ch in '\r\n:') \
        and not any(ch in value for ch in '\r\n')

def forward(host: str, method: str, path: str, headers: dict, body: bytes) -> tuple:
    send = {name: value for name, value in headers.items()
            if name not in HOP and name not in ('content-length', 'expect')
            and header_ok(name, value)}
    send['host'] = host
    send['connection'] = 'keep-alive'
    last = None
    for _ in range(2):
        try:
            channel = _channel(host)
        except Exception as error:
            raise RuntimeError('upstream unreachable: %s' % error) from error
        try:
            channel.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, value in send.items():
                channel.putheader(name, value)
            if body:
                channel.putheader('content-length', str(len(body)))
            channel.endheaders(body or None)
            response = channel.getresponse()
            payload = response.read(MAX_BODY)
            if response.will_close:
                _drop(host)
        except RETRYABLE as error:
            last = error
            _drop(host)
            continue
        return response.status, response.reason or 'OK', response.getheaders(), payload
    raise last or RuntimeError('upstream unavailable')

def tunnel(client, host: str, head: bytes, rest: bytes) -> None:
    raw = socket.create_connection((upstream_address(host), PORT), 10)
    raw.settimeout(30)
    upstream = None
    try:
        upstream = _TLS_OUT.wrap_socket(raw, server_hostname=host)
        upstream.sendall(head + b'\r\n\r\n' + rest)
        if TRACE:
            log('tunnel open %s' % host)
        while True:
            readable, _, broken = select.select((client, upstream), (), (client, upstream), 900)
            if broken or not readable:
                return
            for source in readable:
                try:
                    chunk = source.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                (upstream if source is client else client).sendall(chunk)
    finally:
        for sock in (upstream, raw):
            if sock is None:
                continue
            try:
                sock.close()
            except OSError:
                pass

def read_head(sock, pending: bytes = b'') -> tuple:
    buffer = pending
    while b'\r\n\r\n' not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError('peer closed during headers')
        buffer += chunk
        if len(buffer) > MAX_HEAD:
            raise RuntimeError('header block too large')
    head, rest = buffer.split(b'\r\n\r\n', 1)
    lines = head.decode('latin-1').split('\r\n')
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(':')
        if not sep:
            continue
        headers[name.strip().lower()] = value.strip()
    return lines[0], headers, rest, head

def _until(sock, data: bytes, marker: bytes) -> bytes:
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError('peer closed mid-frame')
        data += chunk
        if len(data) > MAX_BODY:
            raise RuntimeError('payload too large')
    return data

def read_payload(sock, headers: dict, rest: bytes) -> tuple:
    if headers.get('transfer-encoding', '').lower() == 'chunked':
        data = rest
        body = bytearray()
        while True:
            data = _until(sock, data, b'\r\n')
            size_line, data = data.split(b'\r\n', 1)
            try:
                size = int(size_line.split(b';')[0].strip(), 16)
            except ValueError:
                raise RuntimeError('bad chunk size')
            if size < 0:
                raise RuntimeError('negative chunk size')
            if size == 0:
                if data.startswith(b'\r\n'):
                    return bytes(body), data[2:]
                data = _until(sock, data, b'\r\n\r\n')
                return bytes(body), data.split(b'\r\n\r\n', 1)[1]
            while len(data) < size + 2:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError('peer closed inside a chunk')
                data += chunk
            body += data[:size]
            data = data[size + 2:]
            if len(body) > MAX_BODY:
                raise RuntimeError('payload too large')
    try:
        length = int(headers.get('content-length', '0') or 0)
    except ValueError:
        raise RuntimeError('bad content-length')
    if length <= 0:
        return b'', rest
    if length > MAX_BODY:
        raise RuntimeError('payload too large')
    data = rest
    while len(data) < length:
        chunk = sock.recv(min(65536, length - len(data)))
        if not chunk:
            raise ConnectionError('peer closed inside payload')
        data += chunk
    return data[:length], data[length:]

def local_reply(body: bytes) -> tuple:
    return 200, 'OK', [('content-type', 'application/json; charset=utf-8'),
                       ('content-length', str(len(body))),
                       ('cache-control', 'no-store')], body

def send_reply(sock, status: int, reason: str, headers: list, body: bytes, keep: bool = True) -> None:
    lines = ['HTTP/1.1 %d %s' % (status, reason or 'OK')]
    for name, value in headers:
        if name.lower() in HOP or name.lower() == 'content-length':
            continue
        if not header_ok(name, value):
            continue
        lines.append('%s: %s' % (name, value))
    lines.append('content-length: %d' % len(body))
    lines.append('connection: %s' % ('keep-alive' if keep else 'close'))
    sock.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode('latin-1') + body)

def close(sock) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass

def host_allowed(host: str) -> bool:
    name = (host or '').split(':', 1)[0].strip().lower().rstrip('.')
    return name in UPSTREAM_NAMES

def handle(sock, mode: str, items: list, spaces: set, paging: str,
           wide: bool = False, bodies: dict = None, owner: str = '') -> None:
    sock.settimeout(120)
    pending = b''
    try:
        while True:
            request_line, headers, rest, raw_head = read_head(sock, pending)
            parts = request_line.split(' ')
            if len(parts) < 3:
                return
            method, path = parts[0], parts[1]
            host = headers.get('host', '')
            STATS['requests'] += 1
            if not host_allowed(host):
                STATS['refused'] += 1
                send_reply(sock, 421, 'Misdirected Request',
                           [('content-type', 'text/plain')], b'wrong host\n', False)
                return
            if headers.get('upgrade', '').lower() == 'websocket':
                tunnel(sock, host.split(':', 1)[0], raw_head, rest)
                return
            if '100-continue' in headers.get('expect', '').lower():
                sock.sendall(b'HTTP/1.1 100 Continue\r\n\r\n')
            body, pending = read_payload(sock, headers, rest)
            keep = headers.get('connection', '').lower() != 'close'
            started = time.monotonic()
            if TRACE:
                log('%s %s' % (method, redact(path)[:160]))
            hit = is_route(method, path, spaces, wide)
            if not hit and method == 'GET' and path.split('?', 1)[0].lower().endswith('/inventory'):
                key = 'miss:' + path.split('?', 1)[0]
                with _SEEN_LOCK:
                    fresh = key not in _SEEN
                    _SEEN.add(key)
                STATS['inventory'] += 1
                if fresh:
                    log('inventory-shaped route not claimed: %s' % redact(path))
            if hit and owner:
                asked = account_in_route(path)
                if asked and asked != owner:
                    hit = False
                    STATS['other'] += 1
                    with _SEEN_LOCK:
                        fresh = asked not in _SEEN
                        _SEEN.add(asked)
                    if fresh:
                        log('route for another profile - passing through')
                        if ON_MISMATCH is not None:
                            try:
                                ON_MISMATCH(asked, owner)
                            except Exception:
                                pass
            if mode == 'intercept' and hit:
                offset, _ = page_window(path)
                payload = bodies.get(offset) if bodies is not None else None
                if payload is None:
                    payload = encode_rows(dump_rows(items, offset, paging, path))
                    if bodies is not None:
                        bodies[offset] = payload
                status, reason, out_headers, payload = local_reply(payload)
                log('answered offset=%d with %d rows' % (offset, len(items) if offset == 0 else 0))
                if ON_SERVED is not None:
                    try:
                        ON_SERVED(len(items), offset)
                    except Exception:
                        pass
            else:
                try:
                    status, reason, out_headers, payload = forward(host, method, path, headers, body)
                except Exception as error:
                    log('pass-through failed %s: %s' % (redact(path)[:80], error))
                    status, reason = 502, 'Bad Gateway'
                    out_headers, payload = [('content-type', 'text/plain')], b'unavailable\n'
                if mode == 'record' and (hit or sponge(path)):
                    store_reply(path, status, payload)
            if TRACE:
                elapsed = int((time.monotonic() - started) * 1000)
                log('  -> %d %dms' % (status, elapsed))
            send_reply(sock, status, reason, out_headers, payload, keep)
            if not keep:
                return
    except (ConnectionError, RuntimeError, ssl.SSLError, OSError):
        return
    finally:
        close(sock)

def store_name(path: str, account: str = '') -> str:
    slug = re.sub(r'[^A-Za-z0-9._-]+', '_', path.split('?', 1)[0])[:64].strip('_') or 'route'
    stamp = time.strftime('%Y%m%d-%H%M%S')
    tag = account or 'none'
    return '%s_%s_%s.rec' % (stamp, tag, slug)

SPONGE_SUFFIXES = ('/inventory', '/inventory/primarystore', '/inventory/rulesexecution')


def sponge(path: str) -> bool:
    target = path.split('?', 1)[0].lower()
    return any(target.endswith(end) for end in SPONGE_SUFFIXES)


def store_reply(path: str, status: int, payload: bytes) -> None:
    if not 200 <= status < 300:
        log('not stored: status %d' % status)
        return
    body = payload
    if body[:2] == GZIP_MAGIC:
        try:
            body = _inflate_bounded(body)
        except Exception as error:
            log('not stored: compressed body unusable (%s)' % error)
            return
    try:
        document = json.loads(body.decode('utf-8'))
    except Exception:
        log('not stored: body is not json')
        return
    if not isinstance(document, dict):
        log('not stored: body is not an object')
        return
    if 'items' not in document and not path.split('?', 1)[0].lower().endswith('/inventory'):
        log('stored %d bytes -> %s (status %d, no items list)' % (len(body), store_name(path, account_in_route(path)), status))
        os.makedirs(STORE_DIR, exist_ok=True)
        with open(os.path.join(STORE_DIR, store_name(path, account_in_route(path))), 'wb') as handle:
            handle.write(body)
        return
    if 'items' not in document:
        log('not stored: body has no items list')
        return
    os.makedirs(STORE_DIR, exist_ok=True)
    name = store_name(path, account_in_route(path))
    target = os.path.join(STORE_DIR, name)
    counter = 1
    while os.path.exists(target):
        target = os.path.join(STORE_DIR, '%d_%s' % (counter, name))
        counter += 1
    with open(target, 'wb') as handle:
        handle.write(body)
    STATS['stored'] += 1
    log('stored %d rows -> %s (status %d)' % (len(document.get('items') or []), name, status))


def host_from_snapshot(pid: int) -> str:
    try:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                                        ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(0x1000, 0, pid)
        if not handle:
            return ''
        try:
            size = ctypes.c_uint32(32768)
            buffer = ctypes.create_unicode_buffer(size.value)
            if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
                return ''
            return buffer.value
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        return ''

class _ENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', ctypes.c_uint32), ('cntUsage', ctypes.c_uint32),
                ('th32ProcessID', ctypes.c_uint32), ('th32DefaultHeapID', ctypes.c_void_p),
                ('th32ModuleID', ctypes.c_uint32), ('cntThreads', ctypes.c_uint32),
                ('th32ParentProcessID', ctypes.c_uint32), ('pcPriClassBase', ctypes.c_long),
                ('dwFlags', ctypes.c_uint32), ('szExeFile', ctypes.c_wchar * 260)]

def process_rows() -> list:
    rows = []
    try:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    except OSError:
        return rows
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ENTRY32)]
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ENTRY32)]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    snapshot = kernel32.CreateToolhelp32Snapshot(2, 0)
    if not snapshot or snapshot == ctypes.c_void_p(-1).value:
        return rows
    try:
        entry = _ENTRY32()
        entry.dwSize = ctypes.sizeof(_ENTRY32)
        if not kernel32.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry)):
            return rows
        while True:
            rows.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID),
                         entry.szExeFile))
            if not kernel32.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(snapshot))
    return rows

def process_running(names=None) -> bool:
    wanted_names = {name.lower() for name in (names or GAME_NAMES)}
    for pid, _, image in process_rows():
        lowered = image.lower()
        # Ubisoft keeps shipping new exe names (dx11/dx12/vulkan/build tags).
        # Anything under the Siege install called rainbow*.exe counts, so the
        # host entry is not released while the game is actually up.
        if lowered not in wanted_names and not (lowered.startswith('rainbow') and
                                                lowered.endswith('.exe')):
            continue
        full = host_from_snapshot(pid)
        if full and skip_install(full):
            continue
        return True
    return False

def armed() -> bool:
    try:
        with open(HOSTS_PATH, 'r', encoding='utf-8', errors='replace') as handle:
            return HOSTS_LINE in handle.read()
    except OSError:
        return False


def hosts_writable() -> bool:
    """Can this process actually rewrite the host table?"""
    probe = HOSTS_PATH + '.probe'
    try:
        os.makedirs(HOSTS_DIR, exist_ok=True)
        with open(probe, 'wb') as handle:
            handle.write(b'probe')
        os.remove(probe)
        return True
    except OSError:
        try:
            os.remove(probe)
        except OSError:
            pass
        return False

def _hosts_stamp():
    try:
        stat = os.stat(HOSTS_PATH)
    except OSError:
        return None
    return stat.st_atime_ns, stat.st_mtime_ns

def _restore_stamp(stamp) -> None:
    if not stamp or os.name != 'nt':
        return
    try:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                         ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                         ctypes.c_void_p]
        kernel32.SetFileTime.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                         ctypes.c_void_p]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.CreateFileW(HOSTS_PATH, 0x100, 0x1 | 0x2 | 0x4, None, 3, 0x80, None)
        if not handle or handle == ctypes.c_void_p(-1).value:
            return

        def _ft(ns: int):
            filetime = int(ns / 100) + 11644473600000000
            return ctypes.c_uint64(filetime)

        atime, mtime = stamp
        try:
            kernel32.SetFileTime(ctypes.c_void_p(handle), ctypes.byref(_ft(atime)),
                                 ctypes.byref(_ft(mtime)), ctypes.byref(_ft(mtime)))
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        pass

_HOSTS_FAIL = {'note': '', 'at': 0.0}


def _note_hosts_failure(message: str) -> None:
    """Log a host-table failure once per distinct cause, not twice a second."""
    now = time.time()
    if message == _HOSTS_FAIL['note'] and now - _HOSTS_FAIL['at'] < 30.0:
        return
    _HOSTS_FAIL['note'] = message
    _HOSTS_FAIL['at'] = now
    log(message)


def _read_hosts() -> tuple:
    """Current hosts lines, plus whether the file already existed."""
    try:
        with open(HOSTS_PATH, 'r', encoding='utf-8', errors='replace') as handle:
            return handle.read().splitlines(), True
    except OSError as error:
        # Every "gone" flavour means the same thing here: no table to edit.
        # File-not-found, path-not-found and an AV shim faking either all end
        # up in this branch, so rebuild the file instead of giving up.
        code = getattr(error, 'winerror', None) or getattr(error, 'errno', None)
        if code in (2, 3):
            return HOSTS_SEED.splitlines(), False
        raise RuntimeError('host table unreadable: %s' % error) from error


def set_hosts(state: bool) -> bool:
    stamp = _hosts_stamp()
    try:
        lines, existed = _read_hosts()
    except RuntimeError as error:
        _note_hosts_failure(str(error))
        return False
    if not existed:
        # Missing hosts file (privacy tools delete it). Without this the relay
        # can never arm and the capture waits out its full deadline.
        try:
            os.makedirs(HOSTS_DIR, exist_ok=True)
        except OSError as error:
            _note_hosts_failure('host table folder missing: %s' % error)
            return False
        log('host table was missing - rebuilt it')
    present = HOSTS_LINE in lines
    if state == present and existed:
        return True
    if state and not present:
        lines.append(HOSTS_LINE)
    elif not state:
        lines = [line for line in lines if line != HOSTS_LINE]
    payload = ('\r\n'.join(lines) + '\r\n').encode('utf-8')
    temp = HOSTS_PATH + '.tmp'
    try:
        with open(temp, 'wb') as handle:
            handle.write(payload)
        if os.path.exists(HOSTS_PATH):
            try:
                os.chmod(HOSTS_PATH, 0o666)
            except OSError:
                pass
        os.replace(temp, HOSTS_PATH)
    except OSError as error:
        _note_hosts_failure('host table not writable: %s' % error)
        try:
            os.remove(temp)
        except OSError:
            pass
        return False
    _HOSTS_FAIL['note'] = ''
    _restore_stamp(stamp)
    return True


def flush_dns() -> bool:
    """Drop the resolver cache so a new hosts entry takes effect at once."""
    try:
        dnsapi = ctypes.WinDLL('dnsapi', use_last_error=True)
    except Exception:
        return False
    try:
        dnsapi.DnsFlushResolverCache.restype = ctypes.c_int
        if dnsapi.DnsFlushResolverCache():
            return True
    except Exception:
        pass
    try:
        dnsapi.DnsFlushResolverCacheEx.restype = ctypes.c_int
        return bool(dnsapi.DnsFlushResolverCacheEx(None))
    except Exception:
        return False


def hosts_resolves_locally(host: str = UPSTREAM_HOST) -> bool:
    """True when the host table is actually steering the name to the relay."""
    try:
        infos = socket.getaddrinfo(host, PORT, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return False
    for _, _, _, _, sockaddr in infos:
        if sockaddr[0].startswith('127.'):
            return True
    return False

_WATCH_LOCK = threading.Lock()
_WATCHING = False

def watch(interval: float = 0.5) -> bool:
    global _WATCHING
    with _WATCH_LOCK:
        if _WATCHING:
            return False
        _WATCHING = True
    threading.Thread(target=_watch_loop, args=(interval,), daemon=True).start()
    return True

# A game that is still starting shows up in the process list for a moment,
# vanishes, then comes back as the DX11/Vulkan binary. Releasing the host entry
# on that first gap sent the game's real session straight to Ubisoft and the
# capture then only ever saw the launcher. Hold the entry through short gaps.
HOSTS_HOLD = 25.0


def _watch_loop(interval: float) -> None:
    seen_alive_at = 0.0
    while True:
        try:
            alive = process_running()
            state = armed()
            if alive:
                seen_alive_at = time.monotonic()
            elif state and (time.monotonic() - seen_alive_at) < HOSTS_HOLD:
                alive = True
            if alive and not state:
                if set_hosts(True):
                    flush_dns()
                    if hosts_resolves_locally():
                        log('host entry armed')
                    else:
                        _note_hosts_failure(
                            'host entry armed but %s still resolves upstream - '
                            'a DNS policy or a pinned resolver is bypassing the host table'
                            % UPSTREAM_HOST)
            elif not alive and state:
                if set_hosts(False):
                    flush_dns()
                    log('host entry released')
        except Exception as error:
            log('watch loop: %s' % error)
        time.sleep(interval)

def _server_tls(leaf: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(leaf)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(['http/1.1'])
    try:
        context.options |= ssl.OP_NO_RENEGOTIATION
    except AttributeError:
        pass
    return context

def merge_pages(account: str) -> str:
    rows = stored_files()
    if len(rows) < 2:
        return ''
    merged = {}
    for _, _, path in sorted(rows, key=lambda row: row[0]):
        if os.path.basename(path).startswith('base_'):
            continue
        if account and account not in os.path.basename(path).lower():
            continue
        try:
            with open(path, 'rb') as handle:
                page = json.load(handle).get('items') or []
        except (OSError, ValueError):
            continue
        for item in page:
            key = str(item.get('itemId', '')).lower()
            if key and key not in merged:
                merged[key] = item
    if not merged:
        return ''
    target = os.path.join(STORE_DIR, 'base_%s.rec' % (account or 'local'))
    with open(target, 'w', encoding='utf-8') as handle:
        json.dump({'items': list(merged.values())}, handle, separators=(',', ':'))
    return target

def prepare(args) -> tuple:
    items = []
    spaces = set()
    wide = False
    owner = getattr(args, 'owner', '') or ''
    if args.mode == 'record':
        try:
            _, spaces = build_catalog('all')
        except Exception as error:
            wide = True
            log('record mode without catalog: %s' % error)
        return items, spaces, wide, owner
    if args.base == 'real':
        items, spaces = build_real(args.filter, args.extras, args.base_file)
        if not spaces:
            _, spaces = build_catalog('all')
        if not owner:
            owner = account_in_name(args.base_file or newest_store())
    else:
        items, spaces = build_catalog(args.filter)
    with open(CACHE_FILE, 'wb') as sink:
        sink.write(encode_rows(items))
    return items, spaces, wide, owner

def serve(args, stop=None) -> int:
    global CATALOG_DIR
    CATALOG_DIR = args.catalog
    with _SEEN_LOCK:
        _SEEN.clear()
    items, spaces, wide, owner = prepare(args)
    if args.mode != 'record' and not owner:
        log('no account pinned - refusing to answer')
        return 2
    if owner:
        log('pinned to one profile')
    try:
        address = prime()
        if address:
            log('upstream address ready')
    except Exception as error:
        log('upstream lookup failed: %s' % error)

    leaf = os.path.join(ROOT, 'l.pem')
    context = _server_tls(leaf)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    except (AttributeError, OSError):
        pass
    listener.bind((REDIRECT_IP, int(getattr(args, 'port', PORT))))
    listener.listen(MAX_CLIENTS)
    listener.settimeout(1.0)
    log('listening on %s:%d (mode %s)' % (REDIRECT_IP, args.port, args.mode))
    if getattr(args, 'autohosts', False) and watch():
        log('host entry follows the game process')

    gate = threading.BoundedSemaphore(MAX_CLIENTS)
    bodies = {}
    try:
        while True:
            if stop is not None and stop.is_set():
                break
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not gate.acquire(blocking=False):
                close(client)
                continue
            STATS['connects'] += 1
            try:
                tls = context.wrap_socket(client, server_side=True)
            except Exception as error:
                STATS['tls_fail'] += 1
                if STATS['tls_fail'] <= 4:
                    log('handshake refused: %s' % error)
                gate.release()
                close(client)
                continue
            worker = threading.Thread(
                target=_run_one,
                args=(tls, gate, args, items, spaces, wide, bodies, owner),
                daemon=True)
            worker.start()
    finally:
        try:
            listener.close()
        except OSError:
            pass
    return 0

def _run_one(sock, gate, args, items, spaces, wide, bodies, owner) -> None:
    try:
        handle(sock, args.mode, items, spaces, args.paging, wide, bodies, owner)
    except Exception as error:
        log('session ended: %s' % error)
    finally:
        gate.release()

def _parser():
    import argparse
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument('--mode', choices=('passthrough', 'intercept', 'record'), default='intercept')
    parser.add_argument('--filter', choices=('render', 'safe', 'all'), default='render')
    parser.add_argument('--base', choices=('catalog', 'real'), default='catalog')
    parser.add_argument('--extras', type=int, default=0)
    parser.add_argument('--base-file', default=None)
    parser.add_argument('--catalog', default=None)
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--paging', choices=('single', 'honour'), default='single')
    parser.add_argument('--owner', default='')
    parser.add_argument('--trace', action='store_true')
    parser.add_argument('--report', action='store_true')
    parser.add_argument('--autohosts', action='store_true')
    return parser

def report(mode: str = 'render') -> int:
    path = catalog_path()
    document = read_catalog(path)
    rows = document.get('items') or []
    buckets = {}
    for entry in rows:
        kind = (entry.get('type') or '(none)').lower()
        kept, total = buckets.get(kind, (0, 0))
        buckets[kind] = (kept + (1 if wanted(kind, mode) else 0), total + 1)
    order = sorted(buckets.items(), key=lambda pair: -pair[1][0])
    kept_total = sum(k for k, _ in buckets.values())
    log('catalog %s' % path)
    log('mode %s: %d of %d entries served' % (mode, kept_total, len(rows)))
    for kind, (kept, total) in order:
        log('  %-28s %6d kept  of %6d' % (kind, kept, total))
    return kept_total

def main() -> int:
    global TRACE
    args = _parser().parse_args()
    TRACE = bool(args.trace)
    if args.report:
        report(args.filter)
        return 0
    return serve(args)

if __name__ == '__main__':
    sys.exit(main() or 0)
