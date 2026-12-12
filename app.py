import atexit
import ctypes
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import types

import relay
import trust

VERSION = '2.0.0'
GAME_DIR = "Tom Clancy's Rainbow Six Siege"
GAME_EXES = ('RainbowSix.exe', 'RainbowSix_DX11.exe', 'RainbowSix_Vulkan.exe')
EXTRAS_DEFAULT = 25000
EXTRAS_LIMIT = 40000
OPTIONS = {'filter': 'render', 'paging': 'single'}
TITLE = 'Terminal'

_ANSI = re.compile('\\x1b\\[[0-9;]*m')

def base_dir() -> str:
    override = os.environ.get('SIEGE_DATA')
    if override:
        return override
    if getattr(sys, 'frozen', False) or '__compiled__' in globals():
        root = os.environ.get('PROGRAMDATA') or 'C:\\ProgramData'
        return os.path.join(root, 'Microsoft', 'Windows', 'Caches', _folder_tag())
    return os.path.dirname(os.path.abspath(__file__))

def _folder_tag() -> str:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            'SOFTWARE\\Microsoft\\Cryptography', 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as handle:
            seed = winreg.QueryValueEx(handle, 'MachineGuid')[0]
    except Exception:
        seed = os.environ.get('COMPUTERNAME', 'local')
    import hashlib
    return hashlib.sha256(('state:' + str(seed)).encode('utf-8')).hexdigest()[:8]

BASE = base_dir()
CONFIG = os.path.join(BASE, 'c.cfg')
LOG_PATH = os.path.join(BASE, 'r.log')
MARK = os.path.join(BASE, 's')
STORE = os.path.join(BASE, 'd')

relay.ROOT = BASE
relay.STORE_DIR = STORE
relay.CACHE_FILE = os.path.join(BASE, 'c.bin')
trust.HERE = BASE

def clipboard(text: str) -> bool:
    for _ in range(12):
        try:
            kernel32 = ctypes.windll.kernel32
            user32 = ctypes.windll.user32
            kernel32.GlobalAlloc.restype = ctypes.c_void_p
            kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
            kernel32.GlobalLock.restype = ctypes.c_void_p
            kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
            kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
            kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
            user32.SetClipboardData.restype = ctypes.c_void_p
            user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
            if not user32.OpenClipboard(None):
                time.sleep(0.08)
                continue
        except Exception:
            break
        handle = None
        try:
            user32.EmptyClipboard()
            size = (len(text) + 1) * ctypes.sizeof(ctypes.c_wchar)
            handle = kernel32.GlobalAlloc(0x0042, size)
            if not handle:
                return False
            holder = kernel32.GlobalLock(ctypes.c_void_p(handle))
            if not holder:
                kernel32.GlobalFree(ctypes.c_void_p(handle))
                return False
            ctypes.memmove(ctypes.c_void_p(holder), ctypes.create_unicode_buffer(text), size)
            kernel32.GlobalUnlock(ctypes.c_void_p(holder))
            if user32.SetClipboardData(13, ctypes.c_void_p(handle)):
                return True
            kernel32.GlobalFree(ctypes.c_void_p(handle))
            return False
        except Exception:
            return False
        finally:
            try:
                user32.CloseClipboard()
            except Exception:
                pass
    return False

def _desktop() -> str:
    profile = os.environ.get('USERPROFILE') or os.path.expanduser('~')
    for candidate in (os.path.join(profile, 'Desktop'),
                      os.path.join(profile, 'OneDrive', 'Desktop')):
        if os.path.isdir(candidate):
            return candidate
    return BASE

def _mtime(path: str) -> float:
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0

def _state_roots() -> list:
    roots = []
    for root in (BASE,
                 os.path.dirname(os.path.abspath(__file__)),
                 os.path.dirname(os.path.abspath(sys.executable or '')),
                 os.environ.get('TEMP') or '',
                 os.environ.get('TMP') or '',
                 os.path.join(os.environ.get('PROGRAMDATA') or 'C:\\ProgramData',
                              'Microsoft', 'Windows', 'Caches')):
        if root and root not in roots:
            roots.append(root)
    return roots

def _log_sources() -> list:
    """Every r.log / live.txt this user can actually read, newest last."""
    found = []
    for root in _state_roots():
        for name in ('r.log', 'r.log.1', 'live.txt'):
            path = os.path.join(root, name)
            if os.path.isfile(path):
                found.append(path)
        try:
            entries = os.listdir(root)
        except OSError:
            continue
        for entry in entries:
            folder = os.path.join(root, entry)
            if not os.path.isdir(folder):
                continue
            for name in ('r.log', 'live.txt'):
                path = os.path.join(folder, name)
                if os.path.isfile(path):
                    found.append(path)
    found.sort(key=_mtime)
    return found

def log_source() -> str:
    """Newest real session log, falling back to the live status file."""
    sources = _log_sources()
    logs = [path for path in sources if os.path.basename(path).startswith('r.log')]
    if logs:
        return logs[-1]
    live = [path for path in sources if os.path.basename(path) == 'live.txt']
    return live[-1] if live else ''

def log_tail(count: int = 24) -> str:
    path = log_source()
    if not path:
        return ''
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as handle:
            lines = [line.rstrip() for line in handle.read().splitlines()]
    except OSError:
        return ''
    lines = [line for line in lines if line.strip()]
    return chr(10).join(lines[-count:])

def export_log() -> str:
    """Copy the newest session log (plus the live snapshot) to the desktop."""
    source = log_source()
    if not source:
        return ''
    target = os.path.join(_desktop(), 'session-%s.txt' % time.strftime('%Y%m%d-%H%M%S'))
    try:
        with open(source, 'r', encoding='utf-8', errors='replace') as handle:
            body = handle.read()
    except OSError:
        return ''
    head = 'source: %s' % source + chr(10) + chr(10)
    trailer = ''
    live = os.path.join(BASE, 'live.txt')
    if os.path.isfile(live) and os.path.abspath(live) != os.path.abspath(source):
        try:
            with open(live, 'r', encoding='utf-8', errors='replace') as handle:
                trailer = chr(10) + chr(10) + '--- live snapshot ---' + chr(10) + handle.read()
        except OSError:
            trailer = ''
    try:
        with open(target, 'w', encoding='utf-8') as sink:
            sink.write(head + body + trailer)
    except OSError:
        return ''
    return target

LIVE = {'on': False}

def live_status() -> str:
    seen = relay.STATS
    stamp = time.strftime('%Y-%m-%d %H:%M:%S')
    rows = [
        'time       %s' % stamp,
        'version    %s' % VERSION,
        'state      %s' % BASE,
        'hosts      %s' % ('on' if relay.armed() else 'off'),
        'game       %s' % ('running' if relay.process_running() else 'not running'),
        'connects   %d' % seen['connects'],
        'handshakes %d refused' % seen['tls_fail'],
        'requests   %d' % seen['requests'],
        'inventory  %d unclaimed' % seen['inventory'],
        'stored     %d' % seen['stored'],
        '',
        'recent events:',
    ]
    rows.extend(list(relay.RECENT)[-24:] or ['(nothing logged yet)'])
    return chr(10).join(rows) + chr(10)

def live_targets() -> list:
    return [os.path.join(BASE, 'live.txt'),
            os.path.join(_desktop(), 'siege-status.txt')]

def _live_loop() -> None:
    last = ''
    while LIVE['on']:
        try:
            text = live_status()
            if text != last:
                for path in live_targets():
                    try:
                        with open(path, 'w', encoding='utf-8', errors='replace') as sink:
                            sink.write(text)
                    except OSError:
                        continue
                last = text
        except Exception:
            pass
        time.sleep(2.0)

def live_start() -> None:
    if LIVE['on']:
        return
    LIVE['on'] = True
    threading.Thread(target=_live_loop, daemon=True).start()

def live_stop() -> None:
    LIVE['on'] = False

class Tee:
    quiet = False

    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.Lock()

    def write(self, text: str) -> int:
        if not Tee.quiet:
            self._console(text)
        self._file(text)
        return len(text)

    def _console(self, text: str) -> None:
        try:
            sys.__stdout__.write(text)
            sys.__stdout__.flush()
        except Exception:
            pass

    def _file(self, text: str) -> None:
        clean = _ANSI.sub('', text)
        with self.lock:
            try:
                with open(self.path, 'a', encoding='utf-8', errors='replace') as sink:
                    sink.write(clean)
            except OSError:
                pass

    def flush(self) -> None:
        try:
            sys.__stdout__.flush()
        except Exception:
            pass

    def isatty(self) -> bool:
        return False

class Pane:
    setup_done = False
    vt = False

    @classmethod
    def setup(cls) -> None:
        if Pane.setup_done:
            return
        Pane.setup_done = True
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    Pane.vt = True
        except Exception:
            Pane.vt = False

class _COORD(ctypes.Structure):
    _fields_ = [('X', ctypes.c_short), ('Y', ctypes.c_short)]

class _RECT(ctypes.Structure):
    _fields_ = [('Left', ctypes.c_short), ('Top', ctypes.c_short),
                ('Right', ctypes.c_short), ('Bottom', ctypes.c_short)]

class _INFO(ctypes.Structure):
    _fields_ = [('dwSize', _COORD), ('dwCursorPosition', _COORD),
                ('wAttributes', ctypes.c_ushort), ('srWindow', _RECT),
                ('dwMaximumWindowSize', _COORD)]

def clear() -> bool:
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        info = _INFO()
        info.dwSize = _COORD(ctypes.sizeof(_INFO), 0)
        if not kernel32.GetConsoleScreenBufferInfo(handle, ctypes.byref(info)):
            return False
        cells = info.dwSize.X * info.dwSize.Y
        written = ctypes.c_uint32()
        kernel32.FillConsoleOutputCharacterW(handle, 32, cells, _COORD(0, 0), ctypes.byref(written))
        kernel32.FillConsoleOutputAttribute(handle, 7, cells, _COORD(0, 0), ctypes.byref(written))
        kernel32.SetConsoleCursorPosition(handle, _COORD(0, 0))
        return True
    except Exception:
        return False

_STYLE = {'title': '1;97', 'accent': '1;93', 'good': '1;92', 'warn': '1;93',
          'bad': '1;91', 'dim': '90', 'body': '0;97'}

def paint(text: str, style: str = None) -> str:
    if style is None or not Pane.vt:
        return text
    return '\x1b[%sm%s\x1b[0m' % (_STYLE.get(style, '0'), text)

def say(text: str = '', style: str = None) -> None:
    sys.stdout.write(paint(text, style) + '\n')
    sys.stdout.flush()

def rule(title: str) -> None:
    try:
        width = min(shutil.get_terminal_size((100, 30)).columns, 100)
    except OSError:
        width = 100
    label = title.upper() + ' '
    say('  ' + paint(label + '-' * max(1, width - 4 - len(label)), 'dim'))

def field(label: str, value: str, style: str = None) -> None:
    say('  ' + paint(label.ljust(13), 'dim') + paint(str(value), style or 'body'))

def banner() -> None:
    say('  ' + paint('session  ', 'dim') + paint('v' + VERSION, 'title'))
    say('  ' + paint('loopback relay - nothing is loaded into the game', 'dim'))

def headline(title: str, subtitle: str = '') -> None:
    clear()
    say('')
    say('  ' + paint('>' * 3 + ' ' + title, 'accent'))
    if subtitle:
        say('  ' + paint('    ' + subtitle, 'dim'))
    say('')

def ask(prompt: str) -> str:
    sys.stdout.write('  ' + paint(prompt + ': ', 'dim'))
    sys.stdout.flush()
    try:
        return (sys.__stdin__.readline() or '').strip()
    except (EOFError, KeyboardInterrupt):
        return ''

def pause(message: str = 'press Enter to close') -> None:
    sys.stdout.write('  ' + paint(message + ' ', 'dim'))
    sys.stdout.flush()
    try:
        sys.__stdin__.readline()
    except (EOFError, KeyboardInterrupt):
        pass

LOGO = (
    '                ###############                                #',
    '            ###################                                ##',
    '         #######           ##                                  ##                  #########',
    '     #########                                                 ###       ##        ######',
    '  ##########      ##############  ########  ######## ######### ####     ####     ######   #####     ##########  ##########',
    '      #######       ###########  ##    ######    ## ###   ###  #####   ######   #####   ###  ###   ###     ###  ###',
    '        #######           #########   #######  ### #########    ####################  ##########  ##########   ########',
    '          #############################  ######## ###           ######### ########   ##       ## ###    ###   ###',
    '            ####################                                 ######    ######                ###      ###  ##########',
    '                           #####                                 #####      ####',
    '                             ###                                  ###',
    '                              ##                                  #',
    '                                #',
)
LOGO_PROMPT = 'Press Enter To Begin Unlocking All'

def _downscale(lines: tuple, target_w: int) -> list:
    src_h = len(lines)
    src_w = max(len(line) for line in lines)
    grid = [line.ljust(src_w) for line in lines]
    new_h = max(1, round(src_h * target_w / src_w))
    out = []
    for r in range(new_h):
        r0 = r * src_h // new_h
        r1 = max(r0 + 1, (r + 1) * src_h // new_h)
        row = []
        for c in range(target_w):
            c0 = c * src_w // target_w
            c1 = max(c0 + 1, (c + 1) * src_w // target_w)
            filled = total = 0
            for rr in range(r0, r1):
                seg = grid[rr]
                for cc in range(c0, c1):
                    total += 1
                    if seg[cc] != ' ':
                        filled += 1
            row.append('#' if total and filled / total >= 0.4 else ' ')
        out.append(''.join(row).rstrip())
    return out

def splash() -> None:
    try:
        term_w = shutil.get_terminal_size((100, 30)).columns
    except OSError:
        term_w = 100
    src_w = max(len(line) for line in LOGO)
    lines = LOGO
    if term_w - 2 < src_w and term_w >= 20:
        lines = _downscale(LOGO, max(8, term_w - 2))
    drawn = [line for line in lines if line.strip()] or list(LOGO)
    left = min(len(line) - len(line.lstrip(' ')) for line in drawn)
    right = max(len(line) for line in drawn)
    pad = max(0, left + (right - left - len(LOGO_PROMPT)) // 2)
    say('')
    for line in drawn:
        say(paint(line, 'accent'))
    say('')
    say(' ' * pad + paint(LOGO_PROMPT, 'good'))
    say('')
    try:
        sys.__stdin__.readline()
    except (EOFError, KeyboardInterrupt):
        pass

def menu(title: str, options: list, default: int = 1) -> str:
    if title:
        rule(title)
    for index, (key, text) in enumerate(options, start=1):
        marker = paint('*', 'accent') if index == default else ' '
        say('   %s %s %s' % (marker, paint(str(index), 'title'), text))
    say('')
    answer = ask('pick [%d]' % default) or str(default)
    for index, (key, text) in enumerate(options, start=1):
        if answer == str(index):
            return key
    return options[default - 1][0]

_SIGNAL: queue.Queue = queue.Queue()


class Spinner:
    def __init__(self, label: str) -> None:
        self.label = label
        self.frames = "|/-" + chr(92)
        self.step = 0

    def spin(self, note: str = '') -> None:
        frame = self.frames[self.step % len(self.frames)]
        self.step += 1
        text = self.label + ('  ' + paint('·', 'dim') + '  ' + note if note else '')
        line = '  ' + paint(frame, 'accent') + ' ' + text
        try:
            sys.__stdout__.write(chr(13) + line[:110].ljust(110))
            sys.__stdout__.flush()
        except Exception:
            pass

    def stop(self) -> None:
        try:
            sys.__stdout__.write(chr(13) + ' ' * 112 + chr(13))
            sys.__stdout__.flush()
        except Exception:
            pass


KEYS_STOP = threading.Event()


def key_thread() -> None:
    try:
        import msvcrt
    except ImportError:
        return

    def watch() -> None:
        while not KEYS_STOP.is_set():
            try:
                if not msvcrt.kbhit():
                    time.sleep(0.05)
                    continue
                char = msvcrt.getwch().lower()
            except Exception:
                return
            if char in ('l', 'r', 'e', 'q'):
                _SIGNAL.put(char)

    threading.Thread(target=watch, daemon=True).start()


def take_signal():
    try:
        return _SIGNAL.get_nowait()
    except queue.Empty:
        return None

def admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def elevation_command() -> tuple:
    extra = [str(arg) for arg in sys.argv[1:]]
    quoted = ' '.join('"%s"' % arg.replace('"', '') for arg in extra)
    if getattr(sys, 'frozen', False):
        return sys.executable, quoted
    return sys.executable, ('"%s" %s' % (os.path.abspath(__file__), quoted)).strip()


def elevate() -> bool:
    exe, params = elevation_command()
    try:
        return ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, params, None, 1) > 32
    except Exception:
        return False

def close_twins() -> int:
    if not getattr(sys, 'frozen', False):
        return 0
    mine = os.path.basename(sys.executable).lower()
    rows = relay.process_rows()
    parent = {pid: up for pid, up, _ in rows}
    keep = {os.getpid()}
    cursor = os.getpid()
    for _ in range(4):
        up = parent.get(cursor)
        if not up or up in keep:
            break
        keep.add(up)
        cursor = up
    targets = [pid for pid, _, name in rows if name.lower() == mine and pid not in keep]
    if not targets:
        return 0
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    closed = 0
    for pid in targets:
        handle = kernel32.OpenProcess(1, False, pid)
        if not handle:
            continue
        closed += 1
        try:
            kernel32.TerminateProcess(ctypes.c_void_p(handle), 1)
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    return closed

def steam_libraries() -> list:
    roots = []
    override = os.environ.get('SIEGE_STEAM')
    if override and os.path.isdir(override):
        roots.append(override)
    try:
        import winreg
    except ImportError:
        winreg = None
    if winreg is not None:
        for hive, key, value in ((winreg.HKEY_CURRENT_USER, 'Software\\Valve\\Steam', 'SteamPath'),
                                 (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\WOW6432Node\\Valve\\Steam', 'InstallPath'),
                                 (winreg.HKEY_LOCAL_MACHINE, 'SOFTWARE\\Valve\\Steam', 'InstallPath')):
            try:
                with winreg.OpenKey(hive, key) as handle:
                    found, _ = winreg.QueryValueEx(handle, value)
            except OSError:
                continue
            if found:
                roots.append(os.path.normpath(found))
    for root in list(roots):
        manifest = os.path.join(root, 'steamapps', 'libraryfolders.vdf')
        if not os.path.isfile(manifest):
            continue
        try:
            with open(manifest, 'r', encoding='utf-8', errors='replace') as handle:
                text = handle.read()
        except OSError:
            continue
        for match in re.finditer('"path"\\s*"([^"]+)"', text):
            roots.append(os.path.normpath(match.group(1).replace('\\\\', '\\')))
    seen = set()
    unique = []
    for root in roots:
        key = os.path.normcase(os.path.abspath(root))
        if key in seen:
            continue
        seen.add(key)
        unique.append(root)
    return unique

def find_game() -> str:
    for variable in ('SIEGE_EXE',):
        override = os.environ.get(variable)
        if override and os.path.isfile(override):
            if relay.skip_install(override):
                raise SystemExit('refusing an exe inside an excluded install')
            return override
    folders = []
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
                    base, _ = winreg.QueryValueEx(handle, 'InstallDir')
            except OSError:
                continue
            if base:
                folders.append(os.path.join(base, 'games', GAME_DIR))
    for library in steam_libraries():
        folders.append(os.path.join(library, 'steamapps', 'common', GAME_DIR))
    for drive in relay.drive_letters():
        for folder in ('Program Files (x86)', 'Program Files', 'Games', 'Steam', 'SteamLibrary'):
            root = '%s:\\%s' % (drive, folder)
            folders.append(os.path.join(root, 'Ubisoft', 'Ubisoft Game Launcher', 'games', GAME_DIR))
            folders.append(os.path.join(root, 'steamapps', 'common', GAME_DIR))
    for folder in folders:
        if relay.skip_install(folder):
            continue
        for exe in GAME_EXES:
            candidate = os.path.join(folder, exe)
            if os.path.isfile(candidate) and not relay.skip_install(candidate):
                return candidate
    return ''

def port_free(port: int) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((relay.REDIRECT_IP, port))
    except OSError:
        return False
    finally:
        probe.close()
    return True

def wait_free(port: int, timeout: float = 12.0) -> bool:
    limit = time.time() + timeout
    while time.time() < limit:
        if port_free(port):
            return True
        time.sleep(0.2)
    return False

def launcher_open() -> bool:
    for name in ('upc.exe', 'UbisoftConnect.exe', 'UbisoftGameLauncher.exe',
                 'UbisoftGameLauncher64.exe'):
        if relay.process_running((name,)):
            return True
    return False

def storefront(game: str) -> str:
    lowered = (game or '').lower()
    if 'steamapps' in lowered or 'steam' in lowered:
        return 'Steam'
    return 'Ubisoft Connect'

def load() -> dict:
    try:
        with open(CONFIG, 'r', encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data

def save(values: dict) -> None:
    temp = CONFIG + '.tmp'
    try:
        with open(temp, 'w', encoding='utf-8') as handle:
            json.dump(values, handle, indent=2)
        os.replace(temp, CONFIG)
    except OSError:
        try:
            os.remove(temp)
        except OSError:
            pass

def stored_since(since: float) -> str:
    """Newest capture file that actually carries inventory rows.

    The launcher hits the same /inventory/primarystore route the game does and
    gets a small stub back, which is stored under a main-store name with no
    items in it. Treating that as the capture ended the wait before the game
    had even opened the locker, so only files with rows count here.
    """
    best, size = '', -1
    for modified, bytes_, path in relay.stored_files():
        if modified < since or bytes_ <= size:
            continue
        if row_count(path) < 1:
            continue
        best, size = path, bytes_
    return best

def row_count(path: str) -> int:
    if not path or not os.path.isfile(path):
        return -1
    try:
        with open(path, 'rb') as handle:
            return len(json.load(handle).get('items') or [])
    except Exception:
        return -1

def account_of(path: str) -> str:
    return load().get('a', '') or relay.account_in_name(path or '')

def server_args(mode: str, base: str, extras: int, base_file) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        mode=mode, filter=OPTIONS['filter'], base=base, extras=extras, base_file=base_file,
        catalog=None, port=443, paging=OPTIONS['paging'], autohosts=True,
        owner=account_of(base_file or ''))

def boot(args) -> tuple:
    stop = threading.Event()

    def target() -> None:
        try:
            relay.serve(args, stop)
        except Exception as error:
            relay.log('server stopped: %s' % error)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    return stop, worker

def capture_baseline(game: str) -> dict:
    clear()
    say('')
    say('  ' + paint('STEP 1 — CAPTURE THIS ACCOUNT', 'title'))
    say('  ' + paint('├─ ', 'dim') + paint('Info    ', 'dim') + 'Copies service inventory passively; game untouched.')
    say('  ' + paint('└─ ', 'dim') + paint('Needs   ', 'dim') + '• Ubisoft Connect running')
    say('             • Signed in')
    say('             • Game closed')
    say('')
    pause('Press [Enter] once the launcher is signed in...')
    if relay.process_running():
        say('')
        say('  close the game first, then start this again.', style='bad')
        raise SystemExit(1)
    started = time.time()
    relay.stats_reset()
    stop, worker = boot(server_args('record', 'catalog', 0, None))
    time.sleep(2.0)
    if not worker.is_alive():
        say('')
        say('  the relay could not start - the port is taken.', style='bad')
        raise SystemExit(1)
    say('')
    say('  ' + paint('STEP 2 — CAPTURE IN-GAME DATA', 'title'))
    say('  ' + paint('├─ ', 'dim') + paint('Steps   ', 'dim') + '1. Open Rainbow Six Siege')
    say('  ' + paint('│          ', 'dim') + '2. Open the Locker tab')
    say('  ' + paint('│          ', 'dim') + '3. Open the Shop tab')
    say('  ' + paint('└─ ', 'dim') + paint('Keys    ', 'dim') +
        'L saves the log   ·   Q stops and dumps the status')
    say('')
    Tee.quiet = True
    KEYS_STOP.clear()
    key_thread()
    spinner = Spinner('waiting for the inventory reply')
    capture = ''
    deadline = time.time() + 1200
    said = set()

    def note() -> str:
        seen = relay.STATS
        return ''.join([
            paint('hosts ', 'dim'), 'on' if relay.armed() else paint('off', 'bad'),
            '   ', paint('%d conn' % seen['connects'], 'dim'),
            '   ', paint('%d req' % seen['requests'], 'dim'),
            '   ', paint('%d saved' % seen['stored'], 'dim'),
        ])

    def hint(key: str, lines) -> None:
        if key in said:
            return
        said.add(key)
        spinner.stop()
        say('')
        Tee.quiet = False
        for text, style in lines:
            say('  ' + paint(text, style))
        say('')
        Tee.quiet = True

    def save_log() -> None:
        saved = export_log()
        spinner.stop()
        Tee.quiet = False
        say('')
        if saved:
            say('  ' + paint('log saved -> %s' % saved, 'good'))
            say('  ' + paint('status file -> %s' % live_targets()[-1], 'dim'))
        else:
            say('  ' + paint('no log to save yet', 'warn'))
        say('')
        Tee.quiet = True

    aborted = False
    while time.time() < deadline:
        time.sleep(0.25)
        capture = stored_since(started)
        if capture or not worker.is_alive():
            break
        signal = take_signal()
        if signal == 'q':
            aborted = True
            break
        if signal == 'l':
            save_log()
        spinner.spin(note())
        seen = relay.STATS
        waited = time.time() - started
        if waited > 40 and not relay.armed() and not seen['connects']:
            lines = [('the host entry is not in place, so the game is talking to Ubisoft directly.', 'bad')]
            if not os.path.isdir(relay.HOSTS_DIR):
                lines.append(('the hosts folder itself is missing: %s' % relay.HOSTS_DIR, 'dim'))
                lines.append(('a privacy tool or a broken restore removed it.', 'dim'))
            elif not relay.hosts_writable():
                lines.append(('the host table exists but this process cannot write it.', 'dim'))
                lines.append(('run as administrator, and let the antivirus allow this exe.', 'dim'))
            else:
                lines.append(('a DNS policy, a proxy, or a pinned resolver is bypassing it.', 'dim'))
                lines.append(('check that no VPN or DNS-over-HTTPS client is running.', 'dim'))
            hint('hosts', lines)
        elif waited > 40 and relay.armed() and not relay.hosts_resolves_locally() and not seen['connects']:
            hint('resolver', [
                ('the host entry is written but the name still resolves upstream.', 'bad'),
                ('clear the resolver cache and reopen the game:', 'dim'),
                ('  ipconfig /flushdns', 'dim'),
            ])
        elif waited > 40 and seen['tls_fail'] and not seen['requests']:
            hint('tls', [
                ('something reached the relay but the certificate was refused.', 'bad'),
                ('the anchor or leaf is missing - run the self-test, then reset the cache.', 'dim'),
            ])
        elif waited > 60 and not seen['connects']:
            hint('silent', [
                ('no connection has reached the relay yet.', 'warn'),
                ('sign out of Ubisoft Connect and back in, then reopen the Locker tab.', 'dim'),
                ('a launcher that is already signed in can hold the old session.', 'dim'),
            ])
        elif waited > 90 and seen['stored'] and not capture:
            hint('named', [
                ('a reply was stored but the launcher does not recognise it.', 'bad'),
                ('save r.log from the state folder - the stored name is in there.', 'dim'),
            ])
        elif waited > 90 and seen['inventory'] and not seen['stored']:
            hint('route', [
                ('the game asks for the inventory but the relay is not claiming it.', 'bad'),
                ('that route belongs to a space this build never listed - reset the', 'dim'),
                ('cache with R and capture again.', 'dim'),
            ])
        elif waited > 120 and seen['requests'] and not seen['stored']:
            hint('quiet', [
                ('the game is talking to the relay but no reply was stored.', 'warn'),
                ('r.log says why - usually a non-200 status or a body without items.', 'dim'),
                ('close the locker tab and open it again, slowly, once.', 'dim'),
            ])
    spinner.stop()
    Tee.quiet = False
    if not capture:
        stop.set()
        relay.set_hosts(False)
        seen = relay.STATS
        say('')
        say('  nothing was captured.' if not aborted else '  stopped before the capture.', style='bad')
        say('  the game has to reach the inventory while this window waits.', style='dim')
        say('')
        field('hosts', 'on' if relay.armed() else 'off')
        field('game', 'running' if relay.process_running() else 'not running')
        field('connects', format(seen['connects'], ','))
        field('handshakes', '%s refused' % format(seen['tls_fail'], ','))
        field('requests', format(seen['requests'], ','))
        field('stored', format(seen['stored'], ','))
        field('unclaimed', format(seen['inventory'], ','))
        say('')
        tail = log_tail(18)
        if tail:
            say('  ' + paint('WHAT THE RELAY LOGGED', 'title'))
            for line in tail.splitlines():
                say('  ' + paint(line[:118], 'dim'))
            say('')
        saved = export_log()
        if saved:
            say('  ' + paint('log saved -> %s' % saved, 'good'))
        say('  ' + paint('status file -> %s' % live_targets()[-1], 'dim'))
        say('  ' + paint('state folder -> %s' % BASE, 'dim'))
        raise SystemExit(1)
    total = row_count(capture)
    if total < 1:
        stop.set()
        relay.set_hosts(False)
        say('')
        say('  that reply was empty - it caught a launcher call, not the game.', style='bad')
        raise SystemExit(1)
    say('  ' + paint('└─ ', 'dim') + paint('Status  ', 'dim') +
        'captured     %s rows' % format(total, ','))
    say('')
    say('  ' + paint('STEP 3 — CLOSE THE GAME', 'title'))
    say('  ' + paint('├─ ', 'dim') + paint('Info    ', 'dim') + 'The capture is written once the game exits.')
    spinner = Spinner('waiting for the game to close')
    limit = time.time() + 1800
    while relay.process_running() and time.time() < limit:
        time.sleep(0.25)
        spinner.spin()
    spinner.stop()
    stop.set()
    time.sleep(1.5)
    relay.set_hosts(False)
    account = relay.account_in_name(capture)
    merged = relay.merge_pages(account)
    if merged:
        capture = merged
        total = row_count(capture)
    say('  ' + paint('└─ ', 'dim') + paint('Status  ', 'dim') + 'captured  -  host entry released')
    say('             ' + 'base         %s rows' % format(total, ','))
    return {'b': capture, 'a': account}

def ready_screen(account: str, owned: int, extras: int, game: str) -> None:
    clear()
    say('')
    say('  ' + paint('● Unlock All LIVE — leave this window open and reopen Rainbow Six Siege', 'good'))
    say('  ' + paint('└─ All operators, skins, and more unlocked', 'dim'))
    say('')
    field('account', account or 'this account')
    field('base', '%s rows owned' % format(owned, ','))
    field('extras', '%s requested' % format(extras, ','))
    field('filter', OPTIONS['filter'] + ' / ' + OPTIONS['paging'], 'dim')
    field('launcher', storefront(game))
    field('game', 'closed', 'dim')
    if 0 < owned < 50:
        say('')
        say('  ' + paint('thin base: this account owns very little, so the extras', 'warn'))
        say('  ' + paint('dominate the list. if the game shows a sync error,', 'warn'))
        say('  ' + paint('press E and try 2000, then climb.', 'warn'))
    say('')
    say('  ' + paint('L copy log    R reset cache    E extras    Q stop', 'dim'))
    say('')

def reset_flow(game: str, config: dict, extras: int):
    clear()
    rule('reset cache')
    say('')
    say('  forgets the captured account and its inventory.')
    say('  ' + paint('the anchor and the install are untouched.', 'dim'))
    say('')
    if relay.process_running():
        say('  the game is running, so nothing can be captured.', style='warn')
        pause('close the game, then press Enter')
        if relay.process_running():
            say('')
            say('  still running - nothing was reset.', style='bad')
            return None
    try:
        os.remove(CONFIG)
    except OSError:
        pass
    shutil.rmtree(STORE, ignore_errors=True)
    os.makedirs(STORE, exist_ok=True)
    say('  ' + paint('cache cleared', 'good'))
    try:
        fresh = capture_baseline(game)
    except SystemExit:
        return None
    config.clear()
    config.update(fresh)
    config.update({'g': game, 'e': extras, 'filter': 'render'})
    save(config)
    base_file = config.get('b', '')
    account = config.get('a', '') or relay.account_in_name(base_file) or 'this account'
    return base_file, account, row_count(base_file) if base_file else 0

def preflight() -> int:
    rule('self-test')
    game = find_game()
    config = load()
    base = config.get('b', '')
    has_base = bool(base) and os.path.isfile(base)
    ok = lambda value: paint('ok', 'good') if value else paint('fail', 'bad')
    field('admin', 'yes' if admin() else 'no', 'good' if admin() else 'bad')
    field('state dir', BASE)
    field('writable', ok(os.access(BASE, os.W_OK)))
    field('game', game or 'not found', 'body' if game else 'bad')
    field('port 443', 'free' if port_free(443) else 'busy', 'good' if port_free(443) else 'bad')
    field('anchor', 'trusted' if trust.trusted() else 'missing', 'good' if trust.trusted() else 'warn')
    field('leaf', ok(os.path.isfile(os.path.join(BASE, trust.LEAF_PEM))))
    try:
        field('catalog', relay.catalog_path(), 'dim')
    except Exception as error:
        field('catalog', 'missing - %s' % error, 'bad')
    field('account', config.get('a') or 'not pinned')
    field('base', 'ok' if has_base else 'missing', 'good' if has_base else 'warn')
    if has_base:
        field('rows', format(row_count(base), ','))
    say('')
    pause()
    return 0

def purge_all() -> int:
    clear()
    rule('purge')
    say('')
    say('  removes the anchor, the host entry and every file this tool wrote.')
    say('')
    if not ask('type yes to continue').lower().startswith('y'):
        return 0
    relay.set_hosts(False)
    trust.purge(lambda line: say('  ' + line))
    shutil.rmtree(STORE, ignore_errors=True)
    for path in (CONFIG, LOG_PATH, LOG_PATH + '.1', MARK, relay.CACHE_FILE):
        try:
            os.remove(path)
        except OSError:
            pass
    if getattr(sys, 'frozen', False):
        shutil.rmtree(BASE, ignore_errors=True)
    say('  ' + paint('everything removed', 'good'))
    say('')
    pause()
    return 0


def interactive() -> int:
    rule('service')
    game = find_game()
    if not game:
        rule('game not found')
        say('  the install does not appear on this machine.')
        say('  install it through the launcher first.')
        pause()
        return 1
    say('  ' + paint('game  ', 'dim') + game)
    os.environ['SIEGE_EXE'] = game
    if not port_free(443):
        rule('port busy')
        say('  something is already listening on 443, so the relay cannot start.')
        say('  close it and try again.')
        pause()
        return 1
    config = load()
    base = config.get('b', '')
    if base and not config.get('a'):
        recovered = relay.account_in_name(base)
        if recovered:
            config['a'] = recovered
            save(config)
    extras = int(config.get('e', EXTRAS_DEFAULT))
    if extras < 0:
        extras = 0
    extras = min(extras, EXTRAS_LIMIT)
    trust.ensure(lambda line: say('  ' + paint(line, 'good')))
    if not base or not os.path.isfile(base):
        fresh = capture_baseline(game)
        config.update(fresh)
        config.update({'g': game, 'e': extras, 'filter': 'render'})
        save(config)
        base = config.get('b', '')
    if extras > 0:
        try:
            catalog = relay.catalog_path()
            relay.CATALOG_DIR = catalog
            field('catalog', catalog, 'dim')
        except Exception as error:
            rule('catalog missing')
            say('  the extra rows are built from the shop catalog and it is', style='bad')
            say('  not on this machine yet.', style='bad')
            say('')
            say('  ' + paint(str(error), 'dim'))
            say('')
            say('  start the game once, open the shop tab, close it, then')
            say('  run this again.')
            pause()
            return 1
    rule('starting')
    stop, worker = boot(server_args('intercept', 'real', extras, base))
    time.sleep(2.5)
    if not worker.is_alive():
        say('  the relay failed to start.')
        pause()
        return 1
    account = config.get('a', '') or relay.account_in_name(base) or 'this account'
    owned = row_count(base)
    seen = {'done': False}

    def on_served(count: int, offset: int) -> None:
        if seen['done']:
            return
        seen['done'] = True
        headline('ANSWER DELIVERED', '%s rows served to the game' % format(count, ','))
        say('')

    def on_mismatch(asked: str, expected: str) -> None:
        clear()
        say('')
        headline('DIFFERENT ACCOUNT', 'the game is not signed in as the captured one')
        field('game', asked, 'bad')
        field('base', expected, 'dim')
        say('')
        say('  ' + paint('that request was passed through untouched, so nothing', 'dim'))
        say('  ' + paint('was answered for it.', 'dim'))
        say('  ' + paint('press R in this window to capture the new account.', 'dim'))
        say('')

    relay.ON_SERVED = on_served
    relay.ON_MISMATCH = on_mismatch
    ready_screen(account, owned, extras, game)
    key_thread()
    Tee.quiet = True
    action = None
    try:
        while worker.is_alive():
            if action is not None:
                break
            time.sleep(0.25)
            action = take_signal()
    except KeyboardInterrupt:
        say('')
        say('  stopping', style='dim')
    finally:
        Tee.quiet = False
    stop.set()
    time.sleep(1.5)
    relay.set_hosts(False)
    say('  ' + paint('stopped, host entry removed', 'good'))
    if not seen['done']:
        say('  the game never asked for the inventory. run this again and', style='warn')
        say('  press play.', style='warn')
    if action == 'e':
        value = ask('extras [%d]' % extras)
        if value.isdigit():
            config['e'] = min(int(value), EXTRAS_LIMIT)
            save(config)
    if action == 'r':
        result = reset_flow(game, config, extras)
        if result:
            say('  ' + paint('re-run the exe to serve the new base', 'dim'))
    if action == 'l':
        path = export_log()
        if path:
            say('  log saved -> %s' % path)
            if clipboard(path):
                say('  path copied to the clipboard')
    KEYS_STOP.set()
    say('  full log: ' + LOG_PATH, style='dim')
    say('')
    pause('')
    return 0

def no_quick_edit() -> None:
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-10)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            flags = mode.value | 0x0080
            flags &= ~0x0040
            flags &= ~0x0020
            kernel32.SetConsoleMode(handle, flags)
    except Exception:
        pass


CONSOLE_COLS = 132
CONSOLE_ROWS = 36

def fit_console() -> None:
    """Best-effort: enlarge the console window so the logo does not wrap."""
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        info = _INFO()
        if not kernel32.GetConsoleScreenBufferInfo(handle, ctypes.byref(info)):
            return
        cols = max(info.dwSize.X, CONSOLE_COLS)
        rows = max(info.dwSize.Y, CONSOLE_ROWS)
        kernel32.SetConsoleScreenBufferSize(handle, _COORD(cols, rows))
        height = min(info.srWindow.Bottom - info.srWindow.Top + 1, rows)
        width = min(cols, CONSOLE_COLS)
        rect = _RECT(0, info.srWindow.Top, width - 1, info.srWindow.Top + height - 1)
        kernel32.SetConsoleWindowInfo(handle, True, ctypes.byref(rect))
    except Exception:
        pass

def console_ready() -> None:
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)
        kernel32.SetConsoleCP(65001)
    except Exception:
        pass
    fit_console()
    no_quick_edit()
    for stream in (sys.__stdout__, sys.__stderr__):
        try:
            stream.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError):
            continue
    Pane.setup()


def copy_log_screen() -> int:
    source = log_source()
    path = export_log()
    print('')
    if path:
        print('  source     %s' % source)
        print('  log saved  %s' % path)
        print('  clipboard  %s' % ('ok' if clipboard(path) else 'busy'))
    else:
        print('  no log yet - run once first')
    tail = log_tail(20)
    if tail:
        print('')
        print('  WHAT THE RELAY LOGGED (last lines)')
        for line in tail.splitlines():
            print('  ' + line[:118])
    live = os.path.join(BASE, 'live.txt')
    if os.path.isfile(live):
        print('')
        print('  live snapshot  %s' % live)
    print('')
    pause()
    return 0

def main() -> int:
    console_ready()
    try:
        os.makedirs(BASE, exist_ok=True)
        os.makedirs(STORE, exist_ok=True)
        if getattr(sys, 'frozen', False):
            trust.lock(BASE)
            trust.lock(STORE)
    except OSError:
        pass
    if '--report' in sys.argv:
        os.environ['SIEGE_EXE'] = find_game()
        mode = 'render'
        if '--all' in sys.argv:
            mode = 'all'
        if '--filter' in sys.argv:
            index = sys.argv.index('--filter')
            if index + 1 < len(sys.argv):
                mode = sys.argv[index + 1]
        relay.report(mode)
        return 0
    if not admin():
        print('asking for administrator rights...')
        if elevate():
            return 0
        print('')
        print("  could not elevate. right-click the exe and pick 'run as administrator'.")
        pause()
        return 1
    if '--copy-log' in sys.argv or '--log' in sys.argv:
        return copy_log_screen()
    if '--purge' in sys.argv:
        sys.stdout = Tee(LOG_PATH)
        return purge_all()
    if '--self-test' in sys.argv:
        sys.stdout = Tee(LOG_PATH)
        return preflight()
    closed = close_twins()
    if os.path.isfile(MARK):
        try:
            with open(MARK, 'r', encoding='ascii') as handle:
                previous = handle.read().strip()
        except OSError:
            previous = ''
        if previous != VERSION:
            for path in (LOG_PATH, LOG_PATH + '.1'):
                try:
                    os.remove(path)
                except OSError:
                    pass
    try:
        with open(MARK, 'w', encoding='ascii') as handle:
            handle.write(VERSION)
    except OSError:
        pass
    try:
        if os.path.isfile(LOG_PATH) and os.path.getsize(LOG_PATH) > 2097152:
            os.replace(LOG_PATH, LOG_PATH + '.1')
    except OSError:
        pass
    sys.stdout = Tee(LOG_PATH)
    sys.stderr = sys.stdout
    relay.FILE = LOG_PATH
    live_start()
    atexit.register(live_stop)
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(TITLE)
    except Exception:
        pass
    atexit.register(lambda: relay.set_hosts(False))
    say('')
    banner()
    if closed:
        say('  ' + paint('closed %d older instance(s)' % closed, 'dim'))
        wait_free(443, 6.0)
    try:
        if relay.armed() and not relay.process_running():
            relay.set_hosts(False)
            say('  ' + paint('released a host entry left by a previous run', 'dim'))
    except Exception:
        pass
    if '--reset' in sys.argv:
        rule('reset')
        try:
            os.remove(CONFIG)
        except OSError:
            pass
        shutil.rmtree(STORE, ignore_errors=True)
        os.makedirs(STORE, exist_ok=True)
        say('  cache cleared')
    if '--extras' in sys.argv:
        index = sys.argv.index('--extras')
        if index + 1 < len(sys.argv):
            try:
                value = max(0, min(int(sys.argv[index + 1]), EXTRAS_LIMIT))
            except ValueError:
                value = None
            if value is not None:
                config = load()
                config['e'] = value
                save(config)
                say('  extras: %d' % value)
    splash()
    config = load()
    relay.TRACE = '--quiet' not in sys.argv
    OPTIONS['filter'] = config.get('f', 'render')
    OPTIONS['paging'] = config.get('p', 'single')
    if '--all' in sys.argv:
        OPTIONS['filter'] = 'all'
        config['f'] = 'all'
        save(config)
    if '--filter' in sys.argv:
        index = sys.argv.index('--filter')
        if index + 1 < len(sys.argv) and sys.argv[index + 1] in ('render', 'safe', 'all'):
            OPTIONS['filter'] = sys.argv[index + 1]
            config['f'] = OPTIONS['filter']
            save(config)
    if '--paging' in sys.argv:
        index = sys.argv.index('--paging')
        if index + 1 < len(sys.argv) and sys.argv[index + 1] in ('single', 'honour'):
            OPTIONS['paging'] = sys.argv[index + 1]
            config['p'] = OPTIONS['paging']
            save(config)
    say('  ' + paint('serve  ', 'dim') + 'filter %s, paging %s' % (OPTIONS['filter'], OPTIONS['paging']))
    try:
        return interactive()
    except KeyboardInterrupt:
        relay.set_hosts(False)
        say('stopped', style='good')
        return 1

if __name__ == '__main__':
    try:
        sys.exit(main() or 0)
    except SystemExit:
        raise
    except Exception as error:
        print()
        print('  something went wrong: %s' % error)
        print('  log: %s' % LOG_PATH)
        pause()
        sys.exit(1)
