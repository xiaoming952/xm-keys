#!/usr/bin/env python3
# GitHub Actions: 自动在 GitHub 上找可用的 RKP keybox.xml，校验后更新本仓库 keybox-auto.xml + keyboxes.txt
import os, re, json, base64, urllib.request, urllib.error, urllib.parse, datetime, sys, hashlib, glob, subprocess, time, io, zipfile

TOKEN = os.environ.get('GH_TOKEN', '')
UA = 'xm-keys-auto'
OID30 = bytes.fromhex('2b06010401d67902011e')
STATUS_URL = 'https://android.googleapis.com/attestation/status'


def http(url, raw=False, timeout=40):
    h = {'User-Agent': UA}
    if TOKEN:
        h['Authorization'] = 'Bearer ' + TOKEN
    h['Accept'] = 'application/vnd.github.raw' if raw else 'application/vnd.github+json'
    req = urllib.request.Request(url, headers=h)
    return urllib.request.urlopen(req, timeout=timeout).read()


def der_kids(b, s, e):
    out, p = [], s
    while p + 2 <= e:
        tag, l, h = b[p], b[p + 1], 2
        if l & 0x80:
            n = l & 0x7f
            l = 0
            for i in range(n):
                l = (l << 8) | b[p + 2 + i]
            h = 2 + n
        out.append((tag, p + h, p + h + l))
        p = p + h + l
    return out


def parse_time(b, node):
    tag, s, e = node
    t = b[s:e].decode('ascii', 'ignore')
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        y = int(t[0:2]); y = 2000 + y if y < 50 else 1900 + y
        mo, d, hh, mm, ss = int(t[2:4]), int(t[4:6]), int(t[6:8]), int(t[8:10]), int(t[10:12])
    else:  # GeneralizedTime
        y, mo, d, hh, mm, ss = int(t[0:4]), int(t[4:6]), int(t[6:8]), int(t[8:10]), int(t[10:12]), int(t[12:14])
    return datetime.datetime(y, mo, d, hh, mm, ss, tzinfo=datetime.timezone.utc)


def cert_info(pem):
    try:
        der = base64.b64decode(''.join(pem.split()))
        seq = der_kids(der, 0, len(der))[0]
        tbs = der_kids(der, seq[1], seq[2])[0]
        kids = der_kids(der, tbs[1], tbs[2])
        nb = na = None
        serial = None
        for tag, s, e in kids:
            if tag == 0x02 and serial is None:
                serial = der[s:e].hex().lower().lstrip('0')
            if tag == 0x30:
                kk = der_kids(der, s, e)
                if len(kk) == 2 and kk[0][0] in (0x17, 0x18) and kk[1][0] in (0x17, 0x18):
                    nb, na = parse_time(der, kk[0]), parse_time(der, kk[1])
        has_rkp = OID30 in der
        return {'nb': nb, 'na': na, 'serial': serial, 'rkp': has_rkp}
    except Exception:
        return None


def cbor_item(b, p):
    ib = b[p]; p += 1
    major, ai = ib >> 5, ib & 31
    val = ai
    if ai == 24:
        val = b[p]; p += 1
    elif ai == 25:
        val = int.from_bytes(b[p:p + 2], 'big'); p += 2
    elif ai == 26:
        val = int.from_bytes(b[p:p + 4], 'big'); p += 4
    elif ai == 27:
        val = int.from_bytes(b[p:p + 8], 'big'); p += 8
    if major == 0: return val, p
    if major == 1: return -1 - val, p
    if major == 2: return b[p:p + val], p + val
    if major == 3: return b[p:p + val].decode('utf-8', 'ignore'), p + val
    if major == 4:
        arr = []
        for _ in range(val):
            v, p = cbor_item(b, p); arr.append(v)
        return arr, p
    if major == 5:
        o = {}
        for _ in range(val):
            k, p = cbor_item(b, p); v, p = cbor_item(b, p); o[str(k)] = v
        return o, p
    if major == 6:
        return cbor_item(b, p)
    return None, p


def rkp_manufacturer(der):
    i = der.find(OID30)
    if i < 0:
        return ''
    p = i + len(OID30)
    if p < len(der) and der[p] == 0x01:
        p += 2 + der[p + 1]
    if p + 2 > len(der) or der[p] != 0x04:
        return ''
    l = der[p + 1]; h = 2
    if l & 0x80:
        n = l & 0x7f; l = 0
        for k in range(n):
            l = (l << 8) | der[p + 2 + k]
        h = 2 + n
    st = p + h; en = st + l
    if en > len(der):
        return ''
    try:
        o, _ = cbor_item(der, st)
        if isinstance(o, dict) and '3' in o:
            return str(o['3'])
    except Exception:
        pass
    return ''


def revoked_set():
    try:
        j = json.loads(http(STATUS_URL))
        return {k.lower().lstrip('0') for k in j.get('entries', {}).keys()}
    except Exception:
        return set()


RE_CERT = re.compile(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', re.S)


def validate(xml, revoked, now, min_valid_days=3):
    if '<AndroidAttestation' not in xml:
        return None
    parts = re.split(r'<Key[ >]', xml)[1:]
    if not parts:
        return None
    manufacturer = ''
    best_expiry = None
    valid = False
    for part in parts:
        certs = RE_CERT.findall(part)
        if not certs:
            continue
        windows = []
        ok = True
        for c in certs:
            pem = c
            ci = cert_info(pem)
            if not ci or not ci['nb'] or not ci['na']:
                ok = False; break
            der = base64.b64decode(''.join(pem.split()))
            if not manufacturer:
                manufacturer = rkp_manufacturer(der)
            windows.append(ci)
        if not ok:
            continue
        lo = max(w['nb'] for w in windows)
        hi = min(w['na'] for w in windows)
        if not (lo <= now <= hi):
            continue
        if any(w['serial'] in revoked for w in windows):
            continue
        if (hi - now).days < min_valid_days:
            continue
        valid = True
        if best_expiry is None or hi > best_expiry:
            best_expiry = hi
    if not valid or not manufacturer:
        return None
    return {'manufacturer': manufacturer, 'expiry': best_expiry}


RELEASE_REPOS = ['AHMED2111X/falcon_integrity_fix']


def release_xmls():
    out = []
    for repo in RELEASE_REPOS:
        try:
            j = json.loads(http('https://api.github.com/repos/%s/releases/latest' % repo))
        except Exception as e:
            print('release fetch failed', repo, e); continue
        tag = j.get('tag_name')
        for a in j.get('assets', []) or []:
            if not a['name'].lower().endswith('.zip'):
                continue
            try:
                data = http(a['browser_download_url'], raw=True)
                z = zipfile.ZipFile(io.BytesIO(data))
                got = False
                for n in z.namelist():
                    if n.lower().endswith('keybox.xml'):
                        out.append((repo + ' ' + str(tag) + ' ' + n, z.read(n).decode('utf-8', 'ignore')))
                        got = True
                print('release', repo, tag, a['name'], 'keybox' if got else 'no keybox')
            except Exception as e:
                print('release zip err', repo, e)
    return out


SPECTRE_SHUFFLED = b"1dgWnocayqxU3r6vA5lCIPYfHmkV08b4tz+KMsp2NQ9LRXihODwSj7BEFJ/ZuGTe"
SPECTRE_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_SPECTRE_TAB = {s: t for s, t in zip(SPECTRE_SHUFFLED, SPECTRE_STD)}


def decode_spectre(data):
    out = bytearray()
    for b in data:
        if chr(b).isspace():
            continue
        out.append(_SPECTRE_TAB.get(b, b))
    return base64.b64decode(bytes(out))


def mirror_xmls():
    out = []
    base = 'https://rawbin.dpejoh.com'
    try:
        cat = json.loads(http(base + '/catalog'))
    except Exception as e:
        print('mirror catalog err', e); return out
    for e in cat.get('entries', []) or []:
        if e.get('revoked'):
            continue
        src = str(e.get('source') or ''); ver = str(e.get('version') or '')
        if not src or not ver:
            continue
        try:
            data = http(base + '/key/' + src + '/' + ver, raw=True)
            xml = decode_spectre(data).decode('utf-8', 'ignore')
            out.append(('mirror ' + src + '/' + ver, xml))
        except Exception:
            continue
    return out


def k1026_xmls():
    out = []
    host = 'https://hq1026.top'
    cn = '傻逼，都说了没有后门你还不信。'.encode('utf-8').decode('latin-1')
    hdr = {'User-Agent': 'ts32/4.0.7', 'X-Ts32-Token': '21ae6e8330fc0d28825fda54625b0f8e', 'X-1026': cn}
    text = None
    for attempt in range(3):
        try:
            raw = urllib.request.urlopen(urllib.request.Request(host + '/cobalt/v1/keyboxes', headers=hdr), timeout=30).read()
            text = raw.decode('utf-8', 'ignore')
            break
        except Exception as e:
            print('1026 list err', e)
            if attempt < 2:
                time.sleep(3)
    if text is None:
        return out
    for line in text.splitlines():
        parts = line.split('|')
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        xml = None
        for attempt in range(3):
            try:
                xml = urllib.request.urlopen(urllib.request.Request(parts[2], headers=hdr), timeout=30).read().decode('utf-8', 'ignore')
                break
            except Exception as e:
                print('1026 dl err', parts[1], e)
                if attempt < 2:
                    time.sleep(3)
        if xml is None:
            continue
        out.append(('1026 ' + parts[1], xml))
    return out


def main():
    now = datetime.datetime.now(datetime.timezone.utc)
    revoked = revoked_set()
    found = {}
    # 保底：仓库里已有的 keybox 也参与候选，避免某个源临时挂掉时列表缩水（如 1026 返回 522 那次）
    existing = []
    for fn in sorted(glob.glob('keybox-auto*.xml')):
        try:
            existing.append(('existing ' + fn, open(fn, encoding='utf-8').read()))
        except Exception:
            pass
    candidates = release_xmls() + mirror_xmls() + k1026_xmls() + existing
    for name, xml in candidates:
        if len(xml) > 200000:
            continue
        info = validate(xml, revoked, now)
        print('candidate', name, '->', info)
        if not info:
            continue
        cs = re.findall(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', xml, re.S)
        hr = hashlib.sha256()
        for c in cs:
            hr.update(base64.b64decode(''.join(c.split())))
        h = hr.hexdigest()
        if h not in found:
            found[h] = {'xml': xml, **info}
    vals = sorted(found.values(), key=lambda x: x['expiry'], reverse=True)
    chosen = []; seen_mfr = set()
    for v in vals:
        m = v['manufacturer'].strip().lower()
        if m in seen_mfr:
            continue
        seen_mfr.add(m); chosen.append(v)
    for v in vals:
        if len(chosen) >= 10:
            break
        if v not in chosen:
            chosen.append(v)
    chosen = chosen[:10]
    lines = []
    if chosen:
        for fn in glob.glob('keybox-auto*.xml'):
            os.remove(fn)
        for k, v in enumerate(chosen, 1):
            fn = 'keybox-auto.xml' if k == 1 else 'keybox-auto-%d.xml' % k
            open(fn, 'w', encoding='utf-8').write(v['xml'])
            lines.append('自动 RKP %s %d|%s|%s|%s' % (v['manufacturer'], k, fn, v['manufacturer'], v['expiry'].strftime('%Y-%m-%dT%H:%M:%SZ')))
            print('kept', fn, v['manufacturer'], v['expiry'].date())
    else:
        print('no valid RKP keybox found')
    open('keyboxes.txt', 'w', encoding='utf-8').write('# name|path|manufacturer|expiry\n' + '\n'.join(lines) + '\n')
    print('keyboxes.txt updated')
    subprocess.run(['git', 'add', '-A'])
    d = subprocess.run(['git', 'diff', '--cached', '--quiet'])
    if d.returncode != 0:
        subprocess.run(['git', '-c', 'user.name=github-actions[bot]',
                        '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com',
                        'commit', '-m', 'auto: sync keybox'])
        subprocess.run(['git', 'push'])
    return 0

if __name__ == '__main__':
    sys.exit(main())
