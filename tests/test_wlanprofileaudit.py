import json
import plistlib

import pytest

from wlanprofileaudit import cli

WIN_PEAP = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Corp</name>
  <SSIDConfig><SSID><hex>436F7270</hex><name>Corp</name></SSID><nonBroadcast>%(hidden)s</nonBroadcast></SSIDConfig>
  <connectionType>ESS</connectionType><connectionMode>auto</connectionMode>
  <MSM><security>
    <authEncryption><authentication>WPA2</authentication><encryption>AES</encryption><useOneX>true</useOneX></authEncryption>
    <OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><EAPConfig>
      <EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
        <EapMethod><Type xmlns="http://www.microsoft.com/provisioning/EapCommonTypes">25</Type></EapMethod>
        <Config xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
          <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>25</Type>
            <EapType xmlns="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1">
              <ServerValidation><DisableUserPromptForServerValidation>%(noprompt)s</DisableUserPromptForServerValidation>
                <ServerNames>%(names)s</ServerNames>%(ca)s</ServerValidation>
              <FastReconnect>true</FastReconnect><InnerEapOptional>false</InnerEapOptional>
              <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>26</Type></Eap>
              %(perform)s
            </EapType></Eap></Config></EapHostConfig></EAPConfig></OneX>
  </security></MSM>
</WLANProfile>"""

WIN_PSK = """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Home</name>
<SSIDConfig><SSID><name>Home</name></SSID></SSIDConfig><connectionMode>auto</connectionMode>
<MSM><security><authEncryption><authentication>%(auth)s</authentication><encryption>%(enc)s</encryption><useOneX>false</useOneX></authEncryption>
<sharedKey><keyType>passPhrase</keyType><protected>%(prot)s</protected><keyMaterial>%(key)s</keyMaterial></sharedKey></security></MSM></WLANProfile>"""

NM_PEAP = """[connection]
id=Corp
uuid=3f1d
type=wifi
autoconnect=true

[wifi]
mode=infrastructure
ssid=Corp
hidden=true

[wifi-security]
key-mgmt=wpa-eap

[802-1x]
eap=peap;
identity=alice
phase2-auth=mschapv2
password=S3cret-lab
%s
"""

WPA_SUP = """ctrl_interface=/run/wpa_supplicant
network={
    ssid="Corp"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="alice"
    ca_cert="/etc/ssl/corp-ca.pem"
    domain_suffix_match="radius.corp.example"
    phase2="auth=MSCHAPV2"
}
network={
    ssid="Cafe"
    key_mgmt=NONE
}
network={
    ssid="Old"
    key_mgmt=NONE
    wep_key0="abcde"
}
network={
    ssid="Legacy"
    key_mgmt=WPA-PSK
    pairwise=TKIP
    psk="lab-passphrase"
    scan_ssid=1
}
"""


def win_peap(hidden="false", noprompt="false", names="", ca="", perform=""):
    return WIN_PEAP % dict(hidden=hidden, noprompt=noprompt, names=names, ca=ca, perform=perform)


def checks(profile):
    return {f.check: f for f in cli.judge(profile)}



def parse(tmp_path, name, content):
    p = tmp_path / name
    p.write_bytes(content if isinstance(content, bytes) else content.encode())
    return cli.parse_file(str(p))


def test_windows_peap_without_ca(tmp_path):
    [p] = parse(tmp_path, "Corp.xml", win_peap())
    assert p.security == "802.1x" and p.eap == ["PEAP", "MSCHAPv2"] and not p.ca
    c = checks(p)
    assert c["wlan-eap-no-server-validation"].severity == "high"
    assert "prompt" in cli.row(p, 1)["validation"] or "none" in cli.row(p, 1)["validation"]


def test_windows_peap_hardened(tmp_path):
    [p] = parse(tmp_path, "Corp.xml", win_peap(noprompt="true", names="radius.corp.example",
                                                ca="<TrustedRootCA>8a 33 4a 5b </TrustedRootCA>"))
    assert p.ca and p.server_names == "radius.corp.example"
    assert checks(p) == {}


def test_windows_ca_without_name_and_validation_off(tmp_path):
    [p] = parse(tmp_path, "Corp.xml", win_peap(ca="<TrustedRootCA>8a</TrustedRootCA>", noprompt="true"))
    assert set(checks(p)) == {"wlan-eap-no-server-name"}
    [p] = parse(tmp_path, "Corp.xml", win_peap(ca="<TrustedRootCA>8a</TrustedRootCA>", names="r.corp",
                                                perform="<PerformServerValidation xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2\">false</PerformServerValidation>"))
    assert p.validate is False
    assert "Server certificate validation is turned off" in checks(p)["wlan-eap-no-server-validation"].detail


def test_windows_hidden(tmp_path):
    [p] = parse(tmp_path, "Corp.xml", win_peap(hidden="true", noprompt="true", names="r", ca="<TrustedRootCA>8a</TrustedRootCA>"))
    assert set(checks(p)) == {"wlan-hidden-network"}


@pytest.mark.parametrize("auth,enc,prot,key,expect", [
    ("WPA2PSK", "AES", "true", "01000000D08C9DDF", set()),
    ("WPA2PSK", "AES", "false", "lab-passphrase", {"wlan-plaintext-key"}),
    ("WPAPSK", "TKIP", "true", "0100", {"wlan-tkip"}),
    ("open", "WEP", "true", "0100", {"wlan-wep"}),
    ("WPA3SAE", "AES", "true", "0100", set()),
])
def test_windows_psk(tmp_path, auth, enc, prot, key, expect):
    [p] = parse(tmp_path, "Home.xml", WIN_PSK % dict(auth=auth, enc=enc, prot=prot, key=key))
    assert set(checks(p)) == expect


def test_windows_open_autoconnect(tmp_path):
    xml = WIN_PSK.replace("<sharedKey><keyType>passPhrase</keyType><protected>%(prot)s</protected><keyMaterial>%(key)s</keyMaterial></sharedKey>", "")
    [p] = parse(tmp_path, "Cafe.xml", xml % dict(auth="open", enc="none"))
    assert p.security == "open" and checks(p)["wlan-open-autoconnect"].severity == "medium"
    [p] = parse(tmp_path, "Cafe.xml", (xml % dict(auth="open", enc="none")).replace("<connectionMode>auto", "<connectionMode>manual"))
    assert checks(p) == {}


def test_networkmanager(tmp_path):
    [p] = parse(tmp_path, "Corp.nmconnection", NM_PEAP % "")
    c = checks(p)
    assert p.hidden and p.eap == ["PEAP"]
    assert {"wlan-eap-no-server-validation", "wlan-eap-stored-password", "wlan-hidden-network"} == set(c)
    assert "S3cret" not in json.dumps([f.__dict__ for f in c.values()])
    [p] = parse(tmp_path, "Corp.nmconnection", (NM_PEAP % "ca-cert=/etc/ssl/ca.pem\ndomain-suffix-match=radius.corp").replace("password=S3cret-lab\n", "")
                .replace("hidden=true", "hidden=false"))
    assert checks(p) == {}


def test_networkmanager_psk_and_not_wifi(tmp_path):
    nm = "[connection]\nid=Home\ntype=wifi\n[wifi]\nssid=Home\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=lab-passphrase\n"
    [p] = parse(tmp_path, "Home.nmconnection", nm)
    assert p.security == "wpa2-psk" and set(checks(p)) == {"wlan-plaintext-key"}
    assert parse(tmp_path, "eth.nmconnection", "[connection]\nid=eth0\ntype=ethernet\n") == []


def test_wpa_supplicant(tmp_path):
    ps = parse(tmp_path, "wpa_supplicant.conf", WPA_SUP)
    by = {p.ssid: p for p in ps}
    assert set(by) == {"Corp", "Cafe", "Old", "Legacy"}
    assert checks(by["Corp"]) == {}
    assert set(checks(by["Cafe"])) == {"wlan-open-autoconnect"}
    assert {"wlan-wep", "wlan-plaintext-key"} <= set(checks(by["Old"]))
    assert {"wlan-tkip", "wlan-hidden-network", "wlan-plaintext-key"} == set(checks(by["Legacy"]))


def test_mobileconfig(tmp_path):
    pl = {"PayloadType": "Configuration", "PayloadContent": [
        {"PayloadType": "com.apple.wifi.managed", "SSID_STR": "Corp", "AutoJoin": True,
         "EAPClientConfiguration": {"AcceptEAPTypes": [25, 17], "UserPassword": "x"}},
        {"PayloadType": "com.apple.wifi.managed", "SSID_STR": "Corp-Secure", "EncryptionType": "WPA2",
         "PayloadCertificateAnchorUUID": ["A-1"], "EAPClientConfiguration": {"AcceptEAPTypes": [13], "TLSTrustedServerNames": ["radius.corp"]}},
        {"PayloadType": "com.apple.wifi.managed", "SSID_STR": "Guest", "EncryptionType": "None", "HIDDEN_NETWORK": True},
        {"PayloadType": "com.apple.mdm"},
    ]}
    ps = parse(tmp_path, "corp.mobileconfig", plistlib.dumps(pl))
    by = {p.ssid: p for p in ps}
    assert {"wlan-eap-no-server-validation", "wlan-eap-weak-method", "wlan-eap-stored-password"} == set(checks(by["Corp"]))
    assert checks(by["Corp-Secure"]) == {}
    assert {"wlan-open-autoconnect", "wlan-hidden-network"} == set(checks(by["Guest"]))
    [s] = parse(tmp_path, "signed.mobileconfig", b"\x30\x82\x01\x00signed")
    assert "signed" in s.note


def test_bad_and_unknown_files(tmp_path):
    [p] = parse(tmp_path, "broken.xml", "<WLANProfile><name>x")
    assert "could not parse" in p.note
    assert parse(tmp_path, "readme.txt", "hello") == []


def test_end_to_end(tmp_path):
    d = tmp_path / "profiles"
    d.mkdir()
    (d / "Corp.xml").write_text(win_peap())
    (d / "wpa_supplicant.conf").write_text(WPA_SUP)
    out = tmp_path / "w.json"
    assert cli.main([str(d), "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    assert len(r["results"]) == 5 and r["summary"]["high"] >= 2
    assert "lab-passphrase" not in out.read_text() and "abcde" not in out.read_text()


def test_needs_input(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["-q"])
    with pytest.raises(SystemExit):
        cli.main([str(tmp_path / "nope"), "-q"])
