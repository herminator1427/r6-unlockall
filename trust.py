import ctypes
import datetime
import hashlib
import os
import socket
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NAMES = ('public-ubiservices.ubi.com', 'public-ubiservices.ubi.cn')
HERE = os.path.dirname(os.path.abspath(__file__))
ANCHOR_PEM = 'a.pem'
ANCHOR_KEY = 'a.dat'
LEAF_PEM = 'l.pem'
KEY_BITS = 3072
DEFAULT_DAYS = 825
CRYPTPROTECT_LOCAL_MACHINE = 0x00000004

def _blob(data: bytes):
    class _BLOB(ctypes.Structure):
        _fields_ = [('cbData', ctypes.c_uint32), ('pbData', ctypes.c_void_p)]

    size = len(data) or 1
    buffer = ctypes.create_string_buffer(data, size)
    blob = _BLOB(len(data), ctypes.cast(buffer, ctypes.c_void_p))
    blob._keep = buffer
    return blob


def _free(ptr) -> None:
    try:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.LocalFree(ctypes.c_void_p(ptr))
    except Exception:
        pass

def _protect(data: bytes) -> bytes:
    try:
        crypt32 = ctypes.WinDLL('crypt32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    except OSError:
        return data
    source = _blob(data)
    out = _blob(b'')
    ok = crypt32.CryptProtectData(ctypes.byref(source), None, None, None, None,
                                  CRYPTPROTECT_LOCAL_MACHINE, ctypes.byref(out))
    if not ok:
        return data
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _free(out.pbData)

def _unprotect(data: bytes) -> bytes:
    try:
        crypt32 = ctypes.WinDLL('crypt32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    except OSError:
        return data
    source = _blob(data)
    out = _blob(b'')
    if not crypt32.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 0,
                                      ctypes.byref(out)):
        if data.startswith(b'0'):
            return data
        raise RuntimeError('stored key is not readable on this machine')
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _free(out.pbData)

def lock(path: str) -> None:
    _lock_down(path)


TOKEN_QUERY = 0x00000008
TOKEN_USER = 1


def _user_sid() -> str:
    try:
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        advapi32.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                              ctypes.POINTER(ctypes.c_void_p)]
        advapi32.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                                 ctypes.c_void_p, ctypes.c_uint32,
                                                 ctypes.POINTER(ctypes.c_uint32)]
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p,
                                                    ctypes.POINTER(ctypes.c_wchar_p)]
        token = ctypes.c_void_p()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY,
                                         ctypes.byref(token)):
            return ''
        try:
            size = ctypes.c_uint32(0)
            advapi32.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(size))
            if not size.value:
                return ''
            buffer = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, TOKEN_USER, buffer, size.value,
                                                ctypes.byref(size)):
                return ''
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            text = ctypes.c_wchar_p()
            if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(text)):
                return ''
            return text.value or ''
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return ''


def _lock_down(path: str) -> None:
    if os.name != 'nt' or not os.path.exists(path):
        return
    modes = '(OI)(CI)F' if os.path.isdir(path) else 'F'
    principals = ['*S-1-5-18:' + modes, '*S-1-5-32-544:' + modes]
    mine = _user_sid()
    if mine:
        principals.append('*%s:%s' % (mine, modes))
    try:
        subprocess.run(['icacls', path, '/grant:r'] + principals,
                       capture_output=True, timeout=30)
        subprocess.run(['icacls', path, '/inheritance:r'],
                       capture_output=True, timeout=30)
    except Exception:
        pass
    if os.access(path, os.R_OK | os.W_OK):
        return
    try:
        subprocess.run(['icacls', path, '/inheritance:e'], capture_output=True, timeout=30)
    except Exception:
        pass


def _write_private(path: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    handle = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(handle, view):]
    finally:
        os.close(handle)
    _lock_down(path)

def _load_anchor_key() -> rsa.RSAPrivateKey:
    raw = open(os.path.join(HERE, ANCHOR_KEY), 'rb').read()
    return serialization.load_der_private_key(_unprotect(raw), password=None)

def _machine_label() -> str:
    try:
        label = socket.gethostname().split('.')[0].strip().upper()
    except Exception:
        label = ''
    return (label or 'WORKSTATION')[:48]

def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)

def _der(key) -> bytes:
    return key.private_bytes(serialization.Encoding.DER,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())

def mint(days: int = DEFAULT_DAYS) -> x509.Certificate:
    key = _new_key()
    label = _machine_label()
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, label),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, label),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'IT'),
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    anchor = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_private(os.path.join(HERE, ANCHOR_KEY), _protect(_der(key)))
    with open(os.path.join(HERE, ANCHOR_PEM), 'wb') as sink:
        sink.write(anchor.public_bytes(serialization.Encoding.PEM))
    issue_leaf(anchor, days)
    return anchor

def issue_leaf(anchor: x509.Certificate, days: int = DEFAULT_DAYS) -> None:
    key = _new_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAMES[0])]))
        .issuer_name(anchor.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=min(days, 397)))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in NAMES]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
            anchor.public_key()), critical=False)
        .sign(_load_anchor_key(), hashes.SHA256())
    )
    bundle = b''.join((
        key.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
        leaf.public_bytes(serialization.Encoding.PEM),
        anchor.public_bytes(serialization.Encoding.PEM),
    ))
    _write_private(os.path.join(HERE, LEAF_PEM), bundle)

def _anchor_cert():
    path = os.path.join(HERE, ANCHOR_PEM)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, 'rb') as handle:
            return x509.load_pem_x509_certificate(handle.read())
    except Exception:
        return None


def anchor_expired(margin_days: int = 30) -> bool:
    anchor = _anchor_cert()
    if anchor is None:
        return True
    left = anchor.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
    return left < datetime.timedelta(days=margin_days)


def leaf_matches() -> bool:
    anchor = _anchor_cert()
    path = os.path.join(HERE, LEAF_PEM)
    if anchor is None or not os.path.isfile(path):
        return False
    try:
        with open(path, 'rb') as handle:
            block = handle.read()
        paws = x509.load_pem_x509_certificate(block)
    except Exception:
        return False
    if paws.issuer != anchor.subject:
        return False
    try:
        ski = anchor.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier).value.digest
        aki = paws.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier).value.key_identifier
    except Exception:
        return True
    return ski == aki


def thumbprint() -> str | None:
    path = os.path.join(HERE, ANCHOR_PEM)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, 'rb') as handle:
            anchor = x509.load_pem_x509_certificate(handle.read())
    except Exception:
        return None
    return anchor.fingerprint(hashes.SHA1()).hex().upper()

X509_ASN_ENCODING = 0x00000001
PKCS_7_ASN_ENCODING = 0x00010000
ENCODINGS = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
CERT_FIND_SHA1_HASH = 0x00010000
CERT_STORE_PROV_SYSTEM = 11
CERT_SYSTEM_STORE_LOCAL_MACHINE = 0x00020000
CERT_STORE_READONLY_FLAG = 0x00008000
CERT_STORE_ADD_REPLACE_EXISTING = 3
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4


class _CTX(ctypes.Structure):
    _fields_ = [('dwCertEncodingType', ctypes.c_uint32),
                ('pbCertEncoded', ctypes.POINTER(ctypes.c_ubyte)),
                ('cbCertEncoded', ctypes.c_uint32),
                ('pCertInfo', ctypes.c_void_p),
                ('hCertStore', ctypes.c_void_p)]


def _crypt():
    lib = ctypes.WinDLL('crypt32', use_last_error=True)
    lib.CertOpenStore.restype = ctypes.c_void_p
    lib.CertOpenStore.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                                  ctypes.c_uint32, ctypes.c_void_p]
    lib.CertCloseStore.restype = ctypes.c_int
    lib.CertCloseStore.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.CertFindCertificateInStore.restype = ctypes.c_void_p
    lib.CertFindCertificateInStore.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                               ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    lib.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    lib.CertEnumCertificatesInStore.restype = ctypes.c_void_p
    lib.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.CertGetNameStringW.restype = ctypes.c_uint32
    lib.CertGetNameStringW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                       ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    lib.CertCreateCertificateContext.restype = ctypes.c_void_p
    lib.CertCreateCertificateContext.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
    lib.CertAddCertificateContextToStore.restype = ctypes.c_int
    lib.CertAddCertificateContextToStore.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                                     ctypes.c_uint32, ctypes.c_void_p]
    lib.CertDeleteCertificateFromStore.restype = ctypes.c_int
    lib.CertDeleteCertificateFromStore.argtypes = [ctypes.c_void_p]
    return lib


def _open(lib):
    lib.CertOpenSystemStoreW.restype = ctypes.c_void_p
    lib.CertOpenSystemStoreW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    return lib.CertOpenSystemStoreW(None, 'ROOT')


def _find_in(lib, store, digest: bytes):
    class _BLOB(ctypes.Structure):
        _fields_ = [('cbData', ctypes.c_uint32), ('pbData', ctypes.c_void_p)]

    holder = ctypes.create_string_buffer(digest, len(digest))
    blob = _BLOB(len(digest), ctypes.cast(holder, ctypes.c_void_p))
    return lib.CertFindCertificateInStore(store, ENCODINGS, 0, CERT_FIND_SHA1_HASH,
                                          ctypes.byref(blob), None)


def _subject_of(lib, ctx) -> str:
    buffer = ctypes.create_unicode_buffer(512)
    if not lib.CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buffer, 512):
        return ''
    return buffer.value


def _walk(lib, store) -> list:
    rows = []
    ctx = None
    while True:
        ctx = lib.CertEnumCertificatesInStore(store, ctx)
        if not ctx:
            break
        view = ctypes.cast(ctx, ctypes.POINTER(_CTX)).contents
        der = ctypes.string_at(view.pbCertEncoded, view.cbCertEncoded)
        rows.append((hashlib.sha1(der).hexdigest().upper(), _subject_of(lib, ctx)))
    return rows


def installed_thumbprints() -> list[str]:
    label = _machine_label()
    return [thumb for thumb, subject in _entries() if label in subject]


def _anchor_der() -> bytes:
    path = os.path.join(HERE, ANCHOR_PEM)
    if not os.path.isfile(path):
        return b''
    try:
        with open(path, 'rb') as handle:
            return x509.load_pem_x509_certificate(handle.read()).public_bytes(
                serialization.Encoding.DER)
    except Exception:
        return b''


def _entries() -> list:
    lib = _crypt()
    store = _open(lib)
    if not store:
        return []
    try:
        return _walk(lib, store)
    finally:
        lib.CertCloseStore(ctypes.c_void_p(store), 0)


def trusted() -> bool:
    der = _anchor_der()
    if not der:
        return False
    mine = hashlib.sha1(der).hexdigest().upper()
    return any(mine == thumb for thumb, _ in _entries())


def install() -> bool:
    pem = os.path.join(HERE, ANCHOR_PEM)
    if not os.path.isfile(pem):
        return False
    try:
        done = subprocess.run(['certutil', '-addstore', '-f', 'Root', pem],
                              capture_output=True, text=True, timeout=60)
    except Exception:
        return False
    return done.returncode == 0 and trusted()


def _remove(thumb: str) -> bool:
    try:
        done = subprocess.run(['certutil', '-delstore', 'Root', thumb],
                              capture_output=True, text=True, timeout=60)
    except Exception:
        return False
    return done.returncode == 0


def uninstall() -> bool:
    der = _anchor_der()
    if not der:
        return True
    _remove(hashlib.sha1(der).hexdigest().upper())
    return not trusted()


def drop_stale() -> list[str]:
    der = _anchor_der()
    ours = hashlib.sha1(der).hexdigest().upper() if der else ''
    label = _machine_label()
    stale = [(thumb, subject) for thumb, subject in _entries() if label in subject]
    removed = []
    for thumb, _ in stale:
        if ours and thumb == ours:
            continue
        if _remove(thumb):
            removed.append(thumb)
    return removed


def ensure(say=None) -> None:
    here = HERE
    key_file = os.path.join(here, ANCHOR_KEY)
    leaf_file = os.path.join(here, LEAF_PEM)
    anchor_file = os.path.join(here, ANCHOR_PEM)
    usable = os.path.isfile(key_file) and os.path.isfile(anchor_file)
    if usable and anchor_expired(): 
        usable = False
    if usable:
        try:
            _load_anchor_key()
        except Exception:
            usable = False
    if not usable:
        for name in (ANCHOR_KEY, ANCHOR_PEM, LEAF_PEM):
            try:
                os.remove(os.path.join(here, name))
            except OSError:
                pass
        mint()
        if say:
            say('created local signing anchor')
    elif not leaf_matches():
        anchor = x509.load_pem_x509_certificate(open(anchor_file, 'rb').read())
        issue_leaf(anchor)
        if say:
            say('reissued the leaf certificate')
    if not thumbprint():
        raise RuntimeError('anchor file is unreadable')
    dropped = drop_stale()
    if say and dropped:
        say('removed %d superseded root(s)' % len(dropped))
    if trusted():
        return
    if not install():
        raise RuntimeError('could not add the anchor to the machine trust store (needs admin, '
                           'and a policy that allows root changes)')
    if not trusted():
        raise RuntimeError('anchor reported installed but is not present in the trust store')


def purge(say=None) -> None:
    uninstall()
    for name in (ANCHOR_PEM, ANCHOR_KEY, LEAF_PEM):
        try:
            os.remove(os.path.join(HERE, name))
        except OSError:
            pass
    if say:
        say('anchor removed from the trust store')

if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'mint'
    if cmd == 'mint':
        anchor = mint()
        print('wrote', ANCHOR_PEM, LEAF_PEM)
        print('subject:', anchor.subject.rfc4514_string())
        print('sha1   :', anchor.fingerprint(hashes.SHA1()).hex().upper())
    elif cmd == 'install':
        print('installed' if install() else 'failed')
    elif cmd == 'purge':
        purge()
        print('purged')
    elif cmd == 'check':
        print('thumbprint', thumbprint())
        print('trusted   ', trusted())
    else:
        print('usage: trust.py [mint|install|purge|check]')
