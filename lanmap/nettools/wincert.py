"""Проверка цепочки сертификата сайта средствами Windows (CryptoAPI) — так, как её проверяет браузер.

Зачем: Python (OpenSSL) видит только корневые сертификаты, которые уже лежат в хранилище Windows, а Windows
докачивает недостающие корни по запросу. Поэтому «не подтверждён известным центром» от OpenSSL — только повод
спросить Windows. Сам модуль пакетов не шлёт; Windows может скачать недостающий корень из своего обновления —
как при открытии сайта в браузере.

verify_chain([DER листа, DER промежуточных…], имя) → {"ok": bool, "code": код OpenSSL для nettools.site или None,
                                                     "error": текст или None, "win": код Windows}.
Не Windows или сбой API — None (проверить нечем, остаётся вывод OpenSSL)."""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

ENCODING = 0x00010001               # X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
CERT_STORE_PROV_MEMORY = 2
CERT_STORE_ADD_ALWAYS = 4
CERT_CHAIN_POLICY_SSL = 4
AUTHTYPE_SERVER = 2
USAGE_MATCH_TYPE_AND = 0
SERVER_AUTH = b"1.3.6.1.5.5.7.3.1"

# код Windows → (код OpenSSL, как его понимает nettools.site, текст)
WIN_ERRORS = {
    0x800B0101: (10, "срок сертификата истёк или ещё не начался"),
    0x800B0109: (20, "корневой сертификат не доверенный"),
    0x800B010A: (20, "цепочка не строится до доверенного корня"),
    0x800B010F: (62, "сертификат выдан на другое имя"),
    0x800B010D: (20, "сертификат тестового центра"),
    0x800B0110: (None, "сертификат не для сайтов"),
    0x80092010: (None, "сертификат отозван"),
    0x80096004: (None, "подпись сертификата неверна"),
}


class _EnhKeyUsage(ctypes.Structure):
    _fields_ = [("cUsageIdentifier", wintypes.DWORD), ("rgpszUsageIdentifier", ctypes.POINTER(ctypes.c_char_p))]


class _UsageMatch(ctypes.Structure):
    _fields_ = [("dwType", wintypes.DWORD), ("Usage", _EnhKeyUsage)]


class _ChainPara(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("RequestedUsage", _UsageMatch)]


class _SslPolicyPara(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("dwAuthType", wintypes.DWORD), ("fdwChecks", wintypes.DWORD),
                ("pwszServerName", wintypes.LPCWSTR)]


class _PolicyPara(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("dwFlags", wintypes.DWORD), ("pvExtraPolicyPara", ctypes.c_void_p)]


class _PolicyStatus(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("dwError", wintypes.DWORD), ("lChainIndex", wintypes.LONG),
                ("lElementIndex", wintypes.LONG), ("pvExtraPolicyStatus", ctypes.c_void_p)]


def _api():
    lib = ctypes.WinDLL("crypt32", use_last_error=True)
    lib.CertCreateCertificateContext.restype = ctypes.c_void_p
    lib.CertCreateCertificateContext.argtypes = [wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD]
    lib.CertOpenStore.restype = ctypes.c_void_p
    lib.CertOpenStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
    lib.CertAddEncodedCertificateToStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_char_p,
                                                     wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    lib.CertGetCertificateChain.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.POINTER(_ChainPara), wintypes.DWORD, ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_void_p)]
    lib.CertVerifyCertificateChainPolicy.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_PolicyPara),
                                                     ctypes.POINTER(_PolicyStatus)]
    lib.CertFreeCertificateChain.argtypes = [ctypes.c_void_p]
    lib.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    lib.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    return lib


def verify_chain(ders: list[bytes], host: str, api=None) -> dict | None:
    if not ders or (api is None and sys.platform != "win32"):
        return None
    try:
        lib = api or _api()
    except OSError:
        return None
    leaf = store = chain = None
    try:
        leaf = lib.CertCreateCertificateContext(ENCODING, bytes(ders[0]), len(ders[0]))
        store = lib.CertOpenStore(CERT_STORE_PROV_MEMORY, 0, None, 0, None)
        if not leaf or not store:
            return None
        for der in ders[1:]:
            lib.CertAddEncodedCertificateToStore(store, ENCODING, bytes(der), len(der), CERT_STORE_ADD_ALWAYS, None)
        oids = (ctypes.c_char_p * 1)(SERVER_AUTH)
        para = _ChainPara(ctypes.sizeof(_ChainPara),
                          _UsageMatch(USAGE_MATCH_TYPE_AND, _EnhKeyUsage(1, ctypes.cast(oids, ctypes.POINTER(ctypes.c_char_p)))))
        chain = ctypes.c_void_p()
        if not lib.CertGetCertificateChain(None, leaf, None, store, ctypes.byref(para), 0, None, ctypes.byref(chain)):
            return None
        ssl_para = _SslPolicyPara(ctypes.sizeof(_SslPolicyPara), AUTHTYPE_SERVER, 0, host)
        policy = _PolicyPara(ctypes.sizeof(_PolicyPara), 0, ctypes.cast(ctypes.pointer(ssl_para), ctypes.c_void_p))
        status = _PolicyStatus(ctypes.sizeof(_PolicyStatus))
        if not lib.CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, ctypes.byref(policy),
                                                    ctypes.byref(status)):
            return None
        err = status.dwError & 0xFFFFFFFF
        if err == 0:
            return {"ok": True, "code": None, "error": None, "win": 0}
        code, text = WIN_ERRORS.get(err, (None, f"ошибка Windows 0x{err:08X}"))
        return {"ok": False, "code": code, "error": text, "win": err}
    except (OSError, ValueError, ctypes.ArgumentError):
        return None
    finally:
        if chain:
            lib.CertFreeCertificateChain(chain)
        if leaf:
            lib.CertFreeCertificateContext(leaf)
        if store:
            lib.CertCloseStore(store, 0)
