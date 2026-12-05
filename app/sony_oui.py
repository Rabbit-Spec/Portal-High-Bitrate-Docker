"""Sony / SIE / PS Portal IEEE OUI 数据表（源自 SysPulse v0.1.20 ieee_oui.tsv）"""

PORTAL_OUIS = frozenset(['98:fa:2e', 'a8:47:4a', 'd4:4b:5e'])

SIE_OUIS = frozenset(['00:04:1f', '00:13:15', '00:15:c1', '00:19:c5', '00:1d:0d', '00:1f:a7', '00:22:a6', '00:24:8d', '00:d9:d1', '00:e4:21', '04:f7:78', '0c:70:43', '0c:fe:45', '28:0d:fc', '28:40:dd', '2c:9e:00', '2c:cc:44', '50:b0:3b', '54:e6:fd', '5c:84:3c', '5c:96:66', '68:28:6c', '70:66:2a', '70:9e:29', '78:c8:81', '78:e0:4d', '84:e6:57', '90:47:48', '98:fa:2e', '9c:37:cb', 'a8:47:4a', 'a8:e3:ee', 'b4:0a:d8', 'b4:1f:4d', 'bc:33:29', 'bc:60:a7', 'c0:15:1b', 'c8:4a:a0', 'c8:63:f1', 'd4:4b:5e', 'd4:f7:d5', 'e8:6e:3a', 'ec:74:8c', 'f4:64:12', 'f8:46:1c', 'f8:d0:ac', 'fc:0f:e6', 'fc:ca:40'])

SONY_OUIS = frozenset(['00:01:4a', '00:04:1f', '00:0a:d9', '00:0e:07', '00:0f:de', '00:12:ee', '00:13:15', '00:13:a9', '00:15:c1', '00:16:20', '00:16:b8', '00:18:13', '00:19:63', '00:19:c5', '00:1a:75', '00:1a:80', '00:1b:59', '00:1c:a4', '00:1d:0d', '00:1d:28', '00:1d:ba', '00:1e:45', '00:1e:dc', '00:1f:a7', '00:1f:e4', '00:21:9e', '00:22:98', '00:22:a6', '00:23:45', '00:23:f1', '00:24:8d', '00:24:be', '00:24:ef', '00:25:e7', '00:d9:d1', '00:e4:21', '00:eb:2d', '04:5d:4b', '04:f7:78', '08:00:46', '0c:70:43', '0c:fe:45', '10:4f:a8', '14:3f:a6', '18:00:2d', '1c:7b:21', '20:54:76', '24:21:ab', '28:0d:fc', '28:3f:69', '28:40:dd', '2c:97:ed', '2c:9e:00', '2c:cc:44', '30:17:c8', '30:39:26', '30:75:12', '30:a8:db', '30:f9:ed', '38:18:4c', '38:78:62', '3c:01:ef', '3c:07:71', '3c:38:f4', '40:16:7e', '40:2b:a1', '40:40:a7', '40:b8:37', '44:74:6c', '44:d4:e0', '4c:21:d0', '50:12:5c', '50:b0:3b', '54:26:3d', '54:42:49', '54:53:ed', '54:e6:fd', '58:17:0c', '58:18:62', '58:48:22', '5c:84:3c', '5c:96:66', '5c:b5:24', '68:28:6c', '68:76:4f', '6c:0e:0d', '6c:23:b9', '6c:b2:27', '70:26:05', '70:66:2a', '70:9e:29', '78:84:3c', '78:c8:81', '78:e0:4d', '80:99:e7', '84:00:d2', '84:20:96', '84:8e:df', '84:c7:ea', '84:e0:f4:6', '84:e6:57', '88:c9:e8', '8c:64:22', '90:47:48', '90:c1:15', '94:ce:2c', '94:db:56', '98:fa:2e', '9c:37:cb', '9c:5c:f9', 'a0:e4:53', 'a8:47:4a', 'a8:e3:ee', 'ac:80:0a', 'ac:9b:0a', 'b4:0a:d8', 'b4:1f:4d', 'b4:52:7d', 'b4:52:7e', 'b8:f9:34', 'bc:33:29', 'bc:60:a7', 'bc:6e:64', 'c0:15:1b', 'c4:3a:be', 'c8:4a:a0', 'c8:63:f1', 'cc:98:8b', 'cc:de:80', 'd0:51:62', 'd4:38:9c', 'd4:4b:5e', 'd4:f7:d5', 'd8:d4:3c', 'e0:63:e5', 'e8:6e:3a', 'e8:9e:b4', 'ec:74:8c', 'f0:bf:97', 'f4:64:12', 'f8:46:1c', 'f8:4e:17', 'f8:d0:ac', 'fc:0f:e6', 'fc:ca:40', 'fc:f1:52'])

NON_HANDHELD_SONY_KEYWORDS = (
    "bravia", "xperia", "walkman", "alpha", "ilce-",
    "soundbar", "ht-a", "ht-s", "ht-g", "ht-z", "str-",
    "wh-1000", "wf-1000", "xr-", "kd-", "kdl-", "psvr",
    "speaker", "srs-", "vpl-",
)


def normalize_mac(raw: str) -> str:
    if not raw:
        return ""
    s = raw.strip().lower()
    if ":" in s or "-" in s:
        sep = ":" if ":" in s else "-"
        parts = s.split(sep)
        if len(parts) == 6:
            try:
                vals = [int(p, 16) for p in parts if 1 <= len(p) <= 2]
                if len(vals) == 6 and all(0 <= v <= 255 for v in vals):
                    return ":".join(f"{v:02x}" for v in vals)
            except ValueError:
                return ""
    hex_only = "".join(ch for ch in s if ch in "0123456789abcdef")
    if len(hex_only) == 12:
        return ":".join(hex_only[i:i+2] for i in range(0, 12, 2))
    return ""


def is_locally_administered_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    first = int(norm[:2], 16)
    return (first & 0x02) != 0 and (first & 0x01) == 0


def _match_prefix_set(mac: str, prefix_set: frozenset) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    return norm[:13] in prefix_set or norm[:10] in prefix_set or norm[:8] in prefix_set


def is_portal_oui(mac: str) -> bool:
    return _match_prefix_set(mac, PORTAL_OUIS)


def is_sie_oui(mac: str) -> bool:
    return is_portal_oui(mac) or _match_prefix_set(mac, SIE_OUIS)


def is_sony_oui(mac: str) -> bool:
    return is_sie_oui(mac) or _match_prefix_set(mac, SONY_OUIS)


def is_non_handheld_sony_text(text: str) -> bool:
    if not text:
        return False
    low = text.lower()
    if "portal" in low:
        return False
    if any(k in low for k in NON_HANDHELD_SONY_KEYWORDS):
        return True
    if "tv" in low and "ps" not in low:
        return True
    return False
