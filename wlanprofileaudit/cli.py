"""WLANProfileAudit — reviews the Wi-Fi profiles that clients carry, the other half of an enterprise Wi-Fi review.

An access point can be configured perfectly and still lose its users' passwords if the *clients* accept any RADIUS
certificate. This tool reads saved / deployed Wi-Fi profiles and reports what makes a client join a look-alike
network or hand over its credentials:

* Windows: ``netsh wlan export profile`` XML files (export them *without* ``key=clear``) — or ``--local`` on the host
* Linux: NetworkManager keyfiles (``*.nmconnection``) and ``wpa_supplicant.conf``
* Apple: configuration profiles (``.mobileconfig``, unsigned XML) from MDM

Findings: 802.1X profiles that do not validate the server certificate, pin no CA or no server name; weak EAP methods
(LEAP, EAP-MD5); open networks that auto-connect; WEP and TKIP; hidden networks (the client calls their name
everywhere); keys and EAP passwords stored in clear text in the file. Keys and passwords are never printed."""
from __future__ import annotations

import configparser
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import __version__
from . import _core as core

COLUMNS = [("source", "SOURCE"), ("ssid", "SSID"), ("security", "SECURITY"), ("auto", "AUTO"), ("hidden", "HIDDEN"), ("eap", "EAP"),
           ("validation", "SERVER VALIDATION"), ("issues", "ISSUES")]
EAP_TYPES = {4: "EAP-MD5", 6: "GTC", 13: "EAP-TLS", 17: "LEAP", 18: "EAP-SIM", 21: "EAP-TTLS", 23: "EAP-AKA", 25: "PEAP",
             26: "MSCHAPv2", 43: "EAP-FAST", 50: "EAP-AKA'", 55: "TEAP"}
WEAK_EAP = {"LEAP", "EAP-MD5"}
PASSWORD_EAP = {"PEAP", "EAP-TTLS", "EAP-FAST", "TEAP", "LEAP", "EAP-MD5", "PWD", "GTC"}


@dataclass
class Profile:
    source: str
    ssid: str
    security: str = "open"           # open / wep / wpa-psk / wpa2-psk / wpa3-sae / owe / 802.1x
    cipher: str = ""
    auto: bool = True
    hidden: bool = False
    eap: list = field(default_factory=list)
    validate: object = None          # True / False / None (not applicable / unknown)
    ca: bool = False
    server_names: str = ""
    clear_key: bool = False          # a pre-shared or WEP key in clear text in the file
    stored_password: bool = False    # an EAP password in the file
    note: str = ""


def local_tag(e) -> str:
    return e.tag.rsplit("}", 1)[-1]


def find_all(root, name):
    return [e for e in root.iter() if local_tag(e) == name]


def first_text(root, name, default=""):
    for e in root.iter():
        if local_tag(e) == name:
            return (e.text or "").strip()
    return default


# -- parsers -------------------------------------------------------------------------------------------------------
def parse_windows(text: str, source: str) -> list:
    root = ET.fromstring(text)
    p = Profile(source, first_text(root, "name"))
    ssid = [first_text(s, "name") for s in find_all(root, "SSID")]
    p.ssid = ssid[0] if ssid and ssid[0] else p.ssid
    p.hidden = first_text(root, "nonBroadcast").lower() == "true"
    p.auto = first_text(root, "connectionMode", "auto").lower() == "auto"
    auth = first_text(root, "authentication").lower()
    enc = first_text(root, "encryption").lower()
    p.cipher = {"aes": "CCMP", "tkip": "TKIP", "wep": "WEP", "none": "", "gcmp256": "GCMP-256"}.get(enc, enc.upper())
    one_x = first_text(root, "useOneX").lower() == "true" or auth in ("wpa", "wpa2", "wpa3", "wpa3enterprise", "wpa3enterprise192", "wpa3entsuiteb")
    if one_x:
        p.security = "802.1x"
    elif auth in ("open", "shared") and enc == "wep":
        p.security = "wep"
    elif auth == "open":
        p.security = "open"
    elif auth in ("owe",):
        p.security = "owe"
    elif auth.startswith("wpa3"):
        p.security = "wpa3-sae"
    elif auth == "wpapsk":
        p.security = "wpa-psk"
    else:
        p.security = "wpa2-psk"
    for sk in find_all(root, "sharedKey"):
        if first_text(sk, "protected").lower() == "false" and first_text(sk, "keyMaterial"):
            p.clear_key = True
    if p.security == "802.1x":
        types = []
        for e in root.iter():
            if local_tag(e) == "Type" and (e.text or "").strip().isdigit():
                types.append(int(e.text.strip()))
        p.eap = list(dict.fromkeys(EAP_TYPES.get(t, "EAP-%d" % t) for t in types))
        perform = [first_text(e, "PerformServerValidation") for e in [root] if first_text(root, "PerformServerValidation")]
        no_prompt = first_text(root, "DisableUserPromptForServerValidation").lower() == "true"
        p.ca = any((e.text or "").strip() for e in root.iter() if local_tag(e) in ("TrustedRootCA", "TrustedRootCAHash"))
        p.server_names = first_text(root, "ServerNames")
        if perform and perform[0].lower() == "false":
            p.validate = False
        elif "EAP-TLS" in p.eap or "PEAP" in p.eap or "EAP-TTLS" in p.eap or p.ca:
            p.validate = True
        if p.validate and not p.ca and not no_prompt:
            p.note = "no CA pinned: Windows asks the user to accept an unknown certificate"
        p.stored_password = any(local_tag(e) == "Password" and (e.text or "").strip() for e in root.iter())
    return [p]


def parse_nm(text: str, source: str) -> list:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    cp.read_string(text)
    if cp.get("connection", "type", fallback="") not in ("wifi", "802-11-wireless"):
        return []
    sec = "wifi" if cp.has_section("wifi") else "802-11-wireless"
    p = Profile(source, cp.get(sec, "ssid", fallback=cp.get("connection", "id", fallback="?")))
    p.auto = cp.get("connection", "autoconnect", fallback="true").lower() != "false"
    p.hidden = cp.get(sec, "hidden", fallback="false").lower() == "true"
    ws = "wifi-security" if cp.has_section("wifi-security") else "802-11-wireless-security"
    km = cp.get(ws, "key-mgmt", fallback="").lower() if cp.has_section(ws) else ""
    p.security = {"": "open", "none": "wep", "ieee8021x": "wep", "wpa-psk": "wpa2-psk", "sae": "wpa3-sae", "owe": "owe",
                  "wpa-eap": "802.1x", "wpa-eap-suite-b-192": "802.1x"}.get(km, km)
    if cp.has_section(ws):
        if km == "none" and not any(cp.has_option(ws, k) for k in ("wep-key0", "wep-key1", "wep-key-flags", "wep-key-type")):
            p.security = "open"
        pairwise = cp.get(ws, "pairwise", fallback="").lower()
        p.cipher = "TKIP" if pairwise and "ccmp" not in pairwise else ""
        p.clear_key = any(cp.get(ws, k, fallback="") for k in ("psk", "wep-key0", "wep-key1", "wep-key2", "wep-key3"))
    if p.security == "802.1x" and cp.has_section("802-1x"):
        x = cp["802-1x"]
        p.eap = [{"peap": "PEAP", "ttls": "EAP-TTLS", "tls": "EAP-TLS", "leap": "LEAP", "md5": "EAP-MD5", "fast": "EAP-FAST", "pwd": "PWD"}
                 .get(m.strip().lower(), m.strip().upper()) for m in x.get("eap", "").split(";") if m.strip()]
        p.ca = bool(x.get("ca-cert", "") or x.get("ca-path", "") or x.get("system-ca-certs", "").lower() == "true")
        p.server_names = x.get("domain-suffix-match", "") or x.get("domain-match", "") or x.get("altsubject-matches", "") or x.get("subject-match", "")
        p.validate = p.ca
        p.stored_password = bool(x.get("password", ""))
    return [p]


def parse_wpa_supplicant(text: str, source: str) -> list:
    out = []
    for block in re.findall(r"network\s*=\s*\{(.*?)\}", text, re.S):
        kv = {}
        for ln in block.splitlines():
            ln = ln.strip()
            if "=" in ln and not ln.startswith("#"):
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip()
        ssid = kv.get("ssid", "?").strip('"')
        p = Profile(source, ssid)
        p.hidden = kv.get("scan_ssid", "0") == "1"
        p.auto = kv.get("disabled", "0") != "1"
        km = kv.get("key_mgmt", "WPA-PSK WPA-EAP").upper().split()
        if "WPA-EAP" in km or "IEEE8021X" in km or "WPA-EAP-SHA256" in km:
            p.security = "802.1x"
        elif "SAE" in km:
            p.security = "wpa3-sae"
        elif "OWE" in km:
            p.security = "owe"
        elif "WPA-PSK" in km:
            p.security = "wpa2-psk"
        else:
            p.security = "wep" if any(k.startswith("wep_key") for k in kv) else "open"
        pw = kv.get("pairwise", "").upper()
        p.cipher = "TKIP" if pw and "CCMP" not in pw else ""
        psk = kv.get("psk", "")
        p.clear_key = bool(psk.startswith('"') or any(k.startswith("wep_key") for k in kv))
        if p.security == "802.1x":
            p.eap = [{"PEAP": "PEAP", "TTLS": "EAP-TTLS", "TLS": "EAP-TLS", "LEAP": "LEAP", "MD5": "EAP-MD5", "FAST": "EAP-FAST"}
                     .get(m, m) for m in kv.get("eap", "").upper().split()]
            p.ca = bool(kv.get("ca_cert") or kv.get("ca_path"))
            p.server_names = (kv.get("domain_suffix_match") or kv.get("domain_match") or kv.get("altsubject_match") or kv.get("subject_match") or "").strip('"')
            p.validate = p.ca
            p.stored_password = bool(kv.get("password"))
        out.append(p)
    return out


def parse_mobileconfig(data: bytes, source: str) -> list:
    if not data.lstrip().startswith(b"<"):
        return [Profile(source, "?", security="?", note="signed (CMS) profile: export it unsigned to review")]
    pl = plistlib.loads(data)
    out = []
    for item in pl.get("PayloadContent", []) or []:
        if item.get("PayloadType") != "com.apple.wifi.managed":
            continue
        p = Profile(source, item.get("SSID_STR", "?"))
        p.hidden = bool(item.get("HIDDEN_NETWORK"))
        p.auto = item.get("AutoJoin", True) is not False
        enc = str(item.get("EncryptionType", "None"))
        eapc = item.get("EAPClientConfiguration") or {}
        if eapc:
            p.security = "802.1x"
            p.eap = [EAP_TYPES.get(int(t), "EAP-%s" % t) for t in eapc.get("AcceptEAPTypes", [])]
            p.ca = bool(item.get("PayloadCertificateAnchorUUID") or eapc.get("PayloadCertificateAnchorUUID"))
            p.server_names = ", ".join(eapc.get("TLSTrustedServerNames", []) or [])
            p.validate = p.ca or bool(p.server_names)
            p.stored_password = bool(eapc.get("UserPassword"))
        else:
            p.security = {"None": "open", "WEP": "wep", "WPA": "wpa2-psk", "WPA2": "wpa2-psk", "WPA3": "wpa3-sae", "Any": "wpa2-psk"}.get(enc, enc.lower())
            p.clear_key = bool(item.get("Password"))
        out.append(p)
    return out


def parse_file(path: str) -> list:
    with open(path, "rb") as fh:
        data = fh.read()
    name = os.path.basename(path)
    low = name.lower()
    text = data.decode("utf-8-sig", "replace")
    try:
        if low.endswith(".mobileconfig") or b"com.apple.wifi.managed" in data:
            return parse_mobileconfig(data, name)
        if "<WLANProfile" in text:
            return parse_windows(text, name)
        if low.endswith(".nmconnection") or re.search(r"^\[connection\]", text, re.M):
            return parse_nm(text, name)
        if re.search(r"network\s*=\s*\{", text):
            return parse_wpa_supplicant(text, name)
    except (ET.ParseError, configparser.Error, plistlib.InvalidFileException, ValueError) as e:
        return [Profile(name, "?", security="?", note="could not parse: %s" % str(e)[:80])]
    return []


# -- judging -------------------------------------------------------------------------------------------------------
def judge(p: Profile) -> list:
    out = []
    where = "%s (%s)" % (p.ssid, p.source)

    def add(check, title, sev, detail, fix, **ev):
        out.append(core.Finding(p.source, None, check, title, sev, detail, dict({"ssid": p.ssid, "security": p.security}, **ev), fix))

    if p.security == "802.1x":
        password_eap = [m for m in p.eap if m in PASSWORD_EAP]
        if p.validate is False or (not p.ca and not p.server_names and "EAP-TLS" not in p.eap):
            add("wlan-eap-no-server-validation", "%s: 802.1X profile does not validate the RADIUS server" % where,
                "high" if password_eap or not p.eap else "medium",
                "%s. A rogue access point with the same SSID presents any certificate and receives the inner %s authentication "
                "(an MSCHAPv2 exchange can be cracked offline)." % (
                    "Server certificate validation is turned off" if p.validate is False else "No CA is pinned and no server name is set",
                    "/".join(password_eap) or "EAP"),
                "Pin the RADIUS issuing CA and the server name(s), and turn off user prompts for unknown certificates.",
                eap=p.eap, ca_pinned=p.ca, server_names=p.server_names)
        elif p.ca and not p.server_names:
            add("wlan-eap-no-server-name", "%s: CA pinned but no RADIUS server name" % where, "medium",
                "Any certificate from the pinned CA is accepted — when that CA also issues other server certificates (or is a "
                "public CA), an attacker can obtain a valid one.", "Set the expected server name(s) (ServerNames / domain-suffix-match).",
                eap=p.eap)
        weak = [m for m in p.eap if m in WEAK_EAP]
        if weak:
            add("wlan-eap-weak-method", "%s: weak EAP method %s" % (where, ", ".join(weak)), "high",
                "%s sends a password hash that is easily cracked and does not authenticate the server." % ", ".join(weak),
                "Use EAP-TLS, or PEAP / EAP-TTLS with server validation.", eap=p.eap)
        if p.stored_password:
            add("wlan-eap-stored-password", "%s: EAP password stored in the profile" % where, "medium",
                "The profile file contains a user password (not printed). Whoever reads the file has the account.",
                "Do not embed user passwords in profiles; use certificates or prompt the user.")
    if p.security == "open" and p.auto:
        add("wlan-open-autoconnect", "%s: open network joined automatically" % where, "medium",
            "The client joins any access point called %s without authentication — on a rogue AP its traffic and name "
            "lookups go to the attacker." % p.ssid, "Remove the profile or set it to manual connection; prefer OWE / WPA3.")
    if p.security == "wep":
        add("wlan-wep", "%s: WEP" % where, "high", "WEP keys are recovered in minutes from captured traffic.", "Move the network to WPA2/WPA3.")
    if p.cipher == "TKIP":
        add("wlan-tkip", "%s: TKIP only" % where, "medium", "The profile allows only TKIP (deprecated).", "Use CCMP (AES).")
    if p.hidden:
        add("wlan-hidden-network", "%s: hidden network" % where, "low",
            "To find a hidden network the client probes for %s by name wherever it is, which lets an attacker answer as "
            "that network and tracks the device." % p.ssid, "Broadcast the SSID; hiding it adds no security.")
    if p.clear_key and p.security != "802.1x":
        add("wlan-plaintext-key", "%s: network key stored in clear text" % where, "medium",
            "The %s key is readable in the profile file (not printed)." % p.security,
            "Export profiles without key=clear; protect configuration files (NetworkManager: psk-flags=1 / agent-owned).")
    return out


def row(p: Profile, n: int) -> dict:
    if p.security == "802.1x":
        val = "OFF" if p.validate is False else ("CA%s" % (" + %s" % p.server_names if p.server_names else "")) if p.ca else \
            ("names only: %s" % p.server_names if p.server_names else "none")
    else:
        val = ""
    return {"source": p.source, "ssid": p.ssid, "security": p.security + ("/" + p.cipher if p.cipher == "TKIP" else ""),
            "auto": "yes" if p.auto else "no", "hidden": "yes" if p.hidden else "", "eap": "/".join(p.eap), "validation": (val + (" — " + p.note if p.note else "")).strip(" —"),
            "issues": n}


def collect(paths) -> list:
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in sorted(names)]
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise core.TargetError("no such file or directory: %s" % p)
    return files


def local_profiles(tmp: str) -> list:
    """Collects this machine's profiles: netsh export (keys stay protected) or the Linux configuration directories."""
    if sys.platform == "win32":
        subprocess.run(["netsh", "wlan", "export", "profile", "folder=%s" % tmp], capture_output=True, timeout=60)
        return [tmp]
    out = []
    for d in ("/etc/NetworkManager/system-connections", "/etc/wpa_supplicant", "/etc/netplan"):
        if os.path.isdir(d) and os.access(d, os.R_OK | os.X_OK):
            out.append(d)
    for f in ("/etc/wpa_supplicant.conf",):
        if os.path.isfile(f):
            out.append(f)
    return out


async def run(args) -> int:
    paths = list(args.profiles or []) + list(args.targets or [])
    tmp = None
    if args.local:
        tmp = tempfile.mkdtemp(prefix="wlanprof-")
        paths += local_profiles(tmp)
    if not paths:
        raise core.TargetError("give profile files / directories (--profiles), or --local for this machine")
    report = core.Report("wlanprofileaudit", __version__)
    try:
        for f in collect(paths):
            try:
                profiles = parse_file(f)
            except OSError as e:
                core.debug("%s: %s" % (f, e))
                continue
            for p in profiles:
                fs = judge(p)
                report.results.append(row(p, len(fs)))
                report.findings += fs
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    report.targets = len({r["source"] for r in report.results})
    if not report.results:
        core.info("wlanprofileaudit: no Wi-Fi profiles found", args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wlanprofileaudit", "Reviews client Wi-Fi profiles (Windows netsh XML, NetworkManager, wpa_supplicant, Apple "
                         "mobileconfig): 802.1X server validation, weak EAP, open auto-join, WEP / TKIP, hidden networks, keys in "
                         "clear text. TARGET is a profile file or directory.", __version__,
                         epilog="examples:\n  netsh wlan export profile folder=C:\\\\profiles   (no key=clear)\n"
                                "  wlanprofileaudit C:\\\\profiles -o wlan.json\n"
                                "  wlanprofileaudit --profiles mdm/ --profiles nm/ -o wlan.md\n"
                                "  sudo wlanprofileaudit --local")
    g = p.add_argument_group("profiles")
    g.add_argument("--profiles", action="append", metavar="PATH", help="profile file or directory (same as TARGET); repeatable")
    g.add_argument("--local", action="store_true", help="review this machine's saved profiles (Windows: netsh export without keys; "
                                                       "Linux: NetworkManager / wpa_supplicant, needs root)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
