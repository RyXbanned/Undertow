# language: Python 3.10+, file: deploy/preflight.py, target: Windows 10/11 (elevated)
# Pre-session readiness audit for a real Ocean scan target. Read-only: loads no driver,
# deletes nothing. Checks load-path state (Secure Boot / HVCI / test signing / cert),
# shield binaries, leftover Ocean services and files, prefetch, BAM, hosts/proxy/VPN/routes,
# VM markers, and scans the raw NTFS $MFT for deleted OCEAN-*.EXE / OceanGraper.sys records.
# Exit code 0 = no FAIL, 1 = at least one FAIL. Usage: python preflight.py [--root DIR] [--no-mft] [--json]
import argparse, ctypes, datetime, hashlib, json, os, re, struct, subprocess, sys, winreg, ctypes.wintypes as wt

EXPECTED = {
    'ocean_shield.sys': '8e93a42db651a54e78babe5b7b4aa2b7da7bcfbbcbfb010639a513475accf285',
    'ocean_ctl.exe': '86f9fa8d33880d067e30b7fa16d1f9588697cfd1a3efbb8e1bcbf71527d76bc8',
}
CERT_THUMB = 'B9D71B9BAAA420B6D39074C63A866D0C7704AC41'
ARTIFACT_RES = [
    re.compile(r'^ocean-[a-z0-9]{6,12}\.exe$', re.I),
    re.compile(r'^oceangraper\.sys$', re.I),
    re.compile(r'^oceandrv\.(sys|exe)$', re.I),
    re.compile(r'^\.oceancache$', re.I),
]
VM_VENDORS = re.compile(r'vmware|virtualbox|vbox|hyper-v|microsoft corporation.*virtual|qemu|kvm|xen|bochs|parallels|virtual machine', re.I)
VM_DISK = re.compile(r'vmware|vbox|virtual|qemu|msft', re.I)
VM_MAC_OUI = {'00:05:69', '00:0C:29', '00:1C:14', '00:50:56', '08:00:27', '0A:00:27',
              '00:15:5D', '00:03:FF', '52:54:00', '00:16:3E', '00:1C:42'}

RESULTS = []


def add(status, area, msg):
    RESULTS.append({'status': status, 'area': area, 'msg': msg})


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def read_json(path):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return winreg.QueryValueEx(k, '')[0]
    except OSError:
        return None


def reg_value(root, path, name):
    try:
        with winreg.OpenKey(root, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def ps_json(script, timeout=40):
    cmd = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
           '-Command', script]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding='utf-8', errors='replace')
        txt = (p.stdout or '').strip()
        if not txt:
            return None
        return json.loads(txt)
    except Exception:
        return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Raw NTFS $MFT scan (deleted records included)
# ---------------------------------------------------------------------------
class Volume:
    def __init__(self, path=r'\\.\C:'):
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateFileW.restype = wt.HANDLE
        k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
        k32.SetFilePointerEx.argtypes = [wt.HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong), wt.DWORD]
        k32.SetFilePointerEx.restype = wt.BOOL
        k32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
        k32.ReadFile.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]
        self.k32 = k32
        self.h = k32.CreateFileW(path, 0x80000000, 0x3, None, 3, 0, None)
        if self.h in (None, wt.HANDLE(-1).value):
            raise OSError('cannot open %s (err %d) - run elevated' % (path, ctypes.get_last_error()))
        self.sector = 512

    def read(self, offset, size):
        align_off = offset - (offset % self.sector)
        delta = offset - align_off
        align_len = (delta + size + self.sector - 1) // self.sector * self.sector
        self.k32.SetFilePointerEx(self.h, align_off, None, 0)
        buf = ctypes.create_string_buffer(align_len)
        got = wt.DWORD(0)
        ok = self.k32.ReadFile(self.h, buf, align_len, ctypes.byref(got), None)
        if not ok:
            raise OSError('ReadFile failed at %#x (err %d)' % (align_off, ctypes.get_last_error()))
        data = buf.raw[:got.value]
        return data[delta:delta + size]

    def close(self):
        self.k32.CloseHandle(self.h)


class MftScanner:
    def __init__(self, vol):
        self.vol = vol
        boot = vol.read(0, 512)
        if boot[3:11] != b'NTFS    ':
            raise OSError('volume is not NTFS')
        self.bps = struct.unpack_from('<H', boot, 0x0B)[0]
        self.spc = boot[0x0D]
        self.cluster = self.bps * self.spc
        mft_lcn = struct.unpack_from('<Q', boot, 0x30)[0]
        rs = struct.unpack_from('<b', boot, 0x40)[0]
        self.rec_size = (1 << (-rs)) if rs < 0 else rs * self.cluster
        self.vol.sector = max(self.bps, 512)
        rec0 = vol.read(mft_lcn * self.cluster, self.rec_size)
        rec0 = self.fixup(rec0)
        self.extents = self.mft_extents(rec0)
        if not self.extents:
            raise OSError('no $MFT $DATA runs found')
        self.total_records = sum(c for _, c in self.extents) * self.cluster // self.rec_size

    def fixup(self, rec):
        if len(rec) < 48 or rec[:4] != b'FILE':
            return None
        usa_off, usa_cnt = struct.unpack_from('<HH', rec, 4)
        if usa_cnt < 1 or usa_off + usa_cnt * 2 > len(rec):
            return rec
        out = bytearray(rec)
        for i in range(1, usa_cnt):
            pos = i * self.bps - 2
            if pos + 2 > len(out):
                break
            src = usa_off + i * 2
            out[pos:pos + 2] = rec[src:src + 2]
        return bytes(out)

    def mft_extents(self, rec0):
        if not rec0:
            return []
        attrs_off = struct.unpack_from('<H', rec0, 0x14)[0]
        off = attrs_off
        while off + 16 <= len(rec0):
            typ, alen = struct.unpack_from('<II', rec0, off)
            if typ == 0xFFFFFFFF or alen < 16 or off + alen > len(rec0):
                break
            if typ == 0x80 and rec0[off + 8] == 1 and rec0[off + 9] == 0:
                run_off = struct.unpack_from('<H', rec0, off + 0x20)[0]
                p = off + run_off
                end = off + alen
                lcn = 0
                ext = []
                while p < end:
                    head = rec0[p]
                    if head == 0:
                        break
                    lsz, osz = head & 0xF, head >> 4
                    p += 1
                    if lsz == 0 or p + lsz + osz > end:
                        break
                    length = int.from_bytes(rec0[p:p + lsz], 'little')
                    p += lsz
                    delta = int.from_bytes(rec0[p:p + osz], 'little', signed=True)
                    p += osz
                    lcn += delta
                    if length > 0 and lcn > 0:
                        ext.append((lcn, length))
                return ext
            off += alen
        return []

    def record_offset(self, index):
        recs_per_cluster = self.cluster // self.rec_size
        for lcn, clusters in self.extents:
            n = clusters * recs_per_cluster
            if index < n:
                return lcn * self.cluster + index * self.rec_size
            index -= n
        return None

    def read_record(self, index):
        off = self.record_offset(index)
        if off is None:
            return None
        return self.fixup(self.vol.read(off, self.rec_size))

    def iter_records(self):
        chunk_recs = max(1, (2 << 20) // self.rec_size)
        idx = 0
        for lcn, clusters in self.extents:
            base = lcn * self.cluster
            n = clusters * self.cluster // self.rec_size
            done = 0
            while done < n:
                cnt = min(chunk_recs, n - done)
                try:
                    data = self.vol.read(base + done * self.rec_size, cnt * self.rec_size)
                except OSError:
                    break
                for i in range(cnt):
                    rec = data[i * self.rec_size:(i + 1) * self.rec_size]
                    if rec[:4] == b'FILE':
                        rec = self.fixup(rec)
                        if rec:
                            yield idx, rec
                    idx += 1
                done += cnt


def parse_names(rec):
    """Return [(name, parent_index, created, modified, in_use)] for every $FILE_NAME attr."""
    if not rec:
        return []
    flags = struct.unpack_from('<H', rec, 0x16)[0]
    attrs_off = struct.unpack_from('<H', rec, 0x14)[0]
    out = []
    off = attrs_off
    while off + 16 <= len(rec):
        typ, alen = struct.unpack_from('<II', rec, off)
        if typ == 0xFFFFFFFF or alen < 16 or off + alen > len(rec):
            break
        if typ == 0x30 and rec[off + 8] == 0:
            vlen, voff = struct.unpack_from('<IH', rec, off + 0x10)
            v = rec[off + voff:off + voff + vlen]
            if len(v) >= 0x42:
                nlen = v[0x40]
                if 0x42 + nlen * 2 <= len(v):
                    name = v[0x42:0x42 + nlen * 2].decode('utf-16-le', 'replace')
                    parent = struct.unpack_from('<Q', v, 0)[0] & 0xFFFFFFFFFFFF
                    created = struct.unpack_from('<Q', v, 0x08)[0]
                    modified = struct.unpack_from('<Q', v, 0x10)[0]
                    out.append((name, parent, created, modified, bool(flags & 1)))
        off += alen
    return out


def ft_to_str(ft):
    if not ft:
        return '-'
    try:
        dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return '-'


def scan_mft(patterns, label='C:'):
    vol = Volume(r'\\.\C:')
    try:
        sc = MftScanner(vol)
        hits = []
        scanned = 0
        for idx, rec in sc.iter_records():
            scanned += 1
            if idx == 0:
                continue
            names = parse_names(rec)
            if not names:
                continue
            for name, parent, created, modified, in_use in names:
                if any(p.match(name) for p in patterns):
                    hits.append({'record': idx, 'name': name, 'parent_record': parent,
                                 'in_use': in_use, 'created': ft_to_str(created),
                                 'modified': ft_to_str(modified), 'parent_name': ''})
                    break
        for h in hits:
            prec = sc.read_record(h['parent_record'])
            pn = parse_names(prec)
            if pn:
                h['parent_name'] = pn[0][0]
        return {'total_records': sc.total_records, 'scanned': scanned, 'hits': hits}
    finally:
        vol.close()


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def bcd_flags():
    """Read testsigning / nointegritychecks from the live BCD entry via bcdedit.
    Identifier tokens are not localized; only the Yes/No value is."""
    flags = {'testsigning': False, 'nointegritychecks': False}
    try:
        p = subprocess.run(['bcdedit.exe', '/enum', '{current}'], capture_output=True, text=True,
                           timeout=15, encoding='mbcs', errors='replace')
    except Exception:
        return flags
    neg = {'no', 'nein', 'non', 'não', 'nao', 'нет', 'nie', 'hayır', 'hayir', 'いいえ', '아니오', '否'}
    for line in (p.stdout or '').splitlines():
        low = line.strip().lower()
        for key in flags:
            if low.startswith(key):
                rest = low[len(key):].strip()
                if rest and rest not in neg:
                    flags[key] = True
    return flags


def check_load_path():
    sb = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\SecureBoot\State', 'UEFISecureBootEnabled')
    if sb is None:
        add('PASS', 'load-path', 'Secure Boot: legacy/BIOS firmware or state absent (not enforcing)')
    elif sb == 1:
        add('FAIL', 'load-path', 'Secure Boot is ON - test-signed driver will not load (need Microsoft-signed build or disable Secure Boot in UEFI)')
    else:
        add('PASS', 'load-path', 'Secure Boot: off')

    opts = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control', 'SystemStartOptions') or ''
    bcd = bcd_flags()
    # SystemStartOptions carries TESTSIGNING but not NOINTEGRITYCHECKS; read BCD directly too.
    ts = 'TESTSIGNING' in opts.upper() or bcd['testsigning']
    nic = 'NOINTEGRITYCHECKS' in opts.upper() or bcd['nointegritychecks']
    add('PASS' if ts else 'FAIL', 'load-path', 'testsigning: %s' % ('on' if ts else 'OFF (bcdedit /set testsigning on + reboot)'))
    add('PASS' if nic else 'FAIL', 'load-path', 'nointegritychecks: %s' % ('on' if nic else 'OFF (bcdedit /set nointegritychecks on + reboot)'))

    dg = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity', 'Enabled')
    vbs = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\DeviceGuard', 'EnableVirtualizationBasedSecurity')
    info = ps_json("$d = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue; "
                   "[pscustomobject]@{ svc=@($d.SecurityServicesRunning); vbs=[int]$d.VirtualizationBasedSecurityStatus } | ConvertTo-Json -Compress")
    running = (info or {}).get('svc') or []
    if isinstance(running, int):
        running = [running]
    vbs_status = (info or {}).get('vbs', -1)
    hvci_on = (2 in running) or (dg == 1) or (vbs_status == 2 and dg == 1)
    if hvci_on:
        add('FAIL', 'load-path', 'HVCI/Memory Integrity is ON (services=%s, ScenarioEnabled=%s) - test-signed driver blocked' % (running, dg))
    elif vbs_status == 2 and dg is None:
        add('WARN', 'load-path', 'VBS running (services=%s, HVCI scenario not set) - confirm Memory Integrity is off' % running)
    else:
        add('PASS', 'load-path', 'VBS/HVCI off (VBS status=%s, HVCI services=%s)' % (vbs_status, running))

    root = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\\' + CERT_THUMB, 'Blob')
    add('PASS' if root else 'FAIL', 'load-path',
        'ShroudTest cert %s in LocalMachine\\Root: %s' % (CERT_THUMB[:13] + '...', 'yes' if root else 'MISSING (Import-Certificate ShroudTest.cer -CertStoreLocation Cert:\\LocalMachine\\Root)'))


def check_binaries(root_dir):
    cands = []
    if root_dir:
        cands += [os.path.abspath(root_dir), os.path.join(os.path.abspath(root_dir), 'build')]
    here = os.path.dirname(os.path.abspath(__file__))
    cands += [os.path.join(os.path.dirname(here), 'build'), r'C:\vanish']
    for fn, want in EXPECTED.items():
        found = None
        for d in cands:
            p = os.path.join(d, fn)
            if os.path.isfile(p):
                found = p
                break
        if not found:
            add('WARN', 'binaries', '%s not found in %s' % (fn, ', '.join(sorted(set(cands)))))
            continue
        got = sha256_file(found)
        if got == want:
            add('PASS', 'binaries', '%s %s matches expected hash (%d bytes)' % (fn, found, os.path.getsize(found)))
        else:
            add('FAIL', 'binaries', '%s %s hash %s != expected %s' % (fn, found, got[:16], want[:16]))


def check_artifacts():
    # services
    svc_root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services')
    i = 0
    names = []
    while True:
        try:
            names.append(winreg.EnumKey(svc_root, i)); i += 1
        except OSError:
            break
    for n in names:
        if not n.lower().startswith('ocean'):
            continue
        start = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services\\' + n, 'Start')
        img = reg_value(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services\\' + n, 'ImagePath')
        if n.lower() == 'oceanshield':
            add('INFO', 'services', 'OceanShield registered (start=%s, image=%s) - expected when the shield is installed' % (start, img))
        else:
            add('FAIL', 'services', 'leftover Ocean service: %s (start=%s, image=%s) - run ocean_ctl scrub' % (n, start, img))
    if not any(n.lower() in ('oceangraper', 'oceandrv') for n in names):
        add('PASS', 'services', 'no OceanGraper/OceanDrv service registered')

    # driver files
    drv_dir = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'drivers')
    left = [f for f in os.listdir(drv_dir) if 'ocean' in f.lower()] if os.path.isdir(drv_dir) else []
    if left:
        add('FAIL', 'files', 'leftover driver files in System32\\drivers: %s' % ', '.join(left))
    else:
        add('PASS', 'files', 'no Ocean driver files in System32\\drivers')

    # temp / user dirs
    dirs = [os.environ.get('TEMP', ''), os.path.join(os.environ.get('USERPROFILE', ''), 'Downloads'),
            os.path.join(os.environ.get('USERPROFILE', ''), 'Desktop'), os.path.join(os.environ.get('USERPROFILE', ''), 'Documents')]
    hits = []
    for d in dirs:
        if d and os.path.isdir(d):
            try:
                for fn in os.listdir(d):
                    if re.match(r'^ocean-.*\.exe$', fn, re.I) or fn.lower() == '.oceancache':
                        hits.append(os.path.join(d, fn))
            except OSError:
                pass
    cache = os.path.join(os.environ.get('USERPROFILE', ''), '.oceancache')
    if os.path.exists(cache):
        hits.append(cache)
    if hits:
        add('FAIL', 'files', 'leftover Ocean files: %s - run ocean_ctl scrub' % '; '.join(hits[:8]))
    else:
        add('PASS', 'files', 'no Ocean-*.EXE / .oceancache in TEMP, Downloads, Desktop, Documents')

    # prefetch
    pf_dir = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'Prefetch')
    pf = [f for f in os.listdir(pf_dir) if f.upper().startswith('OCEAN') and f.upper().endswith('.PF')] if os.path.isdir(pf_dir) else []
    if pf:
        add('FAIL', 'prefetch', 'leftover prefetch entries: %s - run ocean_ctl scrub' % ', '.join(pf))
    else:
        add('PASS', 'prefetch', 'no OCEAN*.pf prefetch entries')

    # BAM
    bam_base = r'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    bam_hits, bam_denied = [], False
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, bam_base) as k:
            j = 0
            while True:
                try:
                    sid = winreg.EnumKey(k, j); j += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, bam_base + '\\' + sid) as sk:
                        v = 0
                        while True:
                            try:
                                nm, _, _ = winreg.EnumValue(sk, v); v += 1
                            except OSError:
                                break
                            if 'ocean' in nm.lower():
                                bam_hits.append('%s: %s' % (sid[-8:], nm))
                except PermissionError:
                    bam_denied = True
                except OSError:
                    pass
    except PermissionError:
        bam_denied = True
    except OSError:
        pass
    if bam_hits:
        add('FAIL', 'bam', 'leftover BAM entries: %s - run ocean_ctl scrub (SYSTEM pass)' % '; '.join(bam_hits[:6]))
    elif bam_denied:
        add('WARN', 'bam', 'BAM UserSettings not readable from this context - verify via ocean_ctl scrub --as-system')
    else:
        add('PASS', 'bam', 'no Ocean entries in BAM UserSettings')


def check_network():
    hosts = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'drivers', 'etc', 'hosts')
    bad = []
    if os.path.isfile(hosts):
        try:
            for line in open(hosts, encoding='utf-8', errors='replace'):
                s = line.split('#', 1)[0].strip()
                if s and ('anticheat' in s.lower() or 'facebook-media' in s.lower()):
                    bad.append(s)
        except OSError:
            pass
    if bad:
        add('FAIL', 'network', 'hosts file overrides anticheat names: %s' % '; '.join(bad[:4]))
    else:
        add('PASS', 'network', 'hosts file has no anticheat entries')

    pe = reg_value(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyEnable')
    ps = reg_value(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyServer')
    if pe == 1:
        add('WARN', 'network', 'system proxy enabled (%s) - disable for the session or keep egress IP consistent with the account' % ps)
    else:
        add('PASS', 'network', 'no system proxy')

    info = ps_json(
        "$r = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' }); "
        "$n = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object { $_.Name + '|' + $_.InterfaceDescription + '|' + $_.MacAddress }); "
        "$v = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'TAP|WireGuard|OpenVPN|Wintun|ZeroTier|Tailscale|VPN' } | ForEach-Object { $_.Name + '|' + $_.InterfaceDescription }); "
        "[pscustomobject]@{ routes=@($r | ForEach-Object { $_.NextHop + ' if=' + $_.ifIndex + ' metric=' + $_.RouteMetric }); nics=@($n); vpn=@($v) } | ConvertTo-Json -Depth 3 -Compress")
    routes = (info or {}).get('routes') or []
    if isinstance(routes, str):
        routes = [routes]
    if len(routes) == 1:
        add('PASS', 'network', 'one IPv4 default route (%s)' % routes[0])
    elif len(routes) == 0:
        add('WARN', 'network', 'no IPv4 default route found by Get-NetRoute')
    else:
        add('WARN', 'network', '%d IPv4 default routes (multi-homed?): %s' % (len(routes), '; '.join(routes[:4])))
    vpn = (info or {}).get('vpn') or []
    if isinstance(vpn, str):
        vpn = [vpn]
    if vpn:
        add('WARN', 'network', 'VPN-like adapters present: %s' % '; '.join(vpn[:4]))
    else:
        add('PASS', 'network', 'no VPN-like adapters')

    nics = (info or {}).get('nics') or []
    if isinstance(nics, str):
        nics = [nics]
    mac_hits = []
    for rec in nics:
        parts = rec.split('|')
        if len(parts) >= 3:
            oui = parts[2].replace('-', ':').upper()[:8]
            if oui in VM_MAC_OUI:
                mac_hits.append('%s (%s)' % (parts[0], parts[2]))
    if mac_hits:
        add('WARN', 'vm-markers', 'VM MAC OUI on active NIC: %s' % '; '.join(mac_hits))
    return info


def check_vm_markers():
    vmreg = r'SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, vmreg):
            add('WARN', 'vm-markers', 'Hyper-V guest registry key present: HKLM\\%s' % vmreg)
    except OSError:
        pass
    info = ps_json(
        "$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue; "
        "$b = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue; "
        "$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue; "
        "$d = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object { $_.Model }); "
        "$v = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }); "
        "$p = @(Get-Process HD-Player -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }); "
        "[pscustomobject]@{ mfr=$cs.Manufacturer; model=$cs.Model; bios=($b.Manufacturer + ' ' + $b.Name); board=($bb.Manufacturer + ' ' + $bb.Product); disks=$d; video=$v; hdplayer=$p } | ConvertTo-Json -Depth 3 -Compress")
    if not info:
        add('WARN', 'vm-markers', 'CIM query failed; VM markers not fully checked')
        return
    markers = []
    for label, key in (('system', 'mfr'), ('model', 'model'), ('bios', 'bios'), ('board', 'board')):
        val = str(info.get(key) or '')
        if VM_VENDORS.search(val):
            markers.append('%s="%s"' % (label, val))
    disks = info.get('disks') or []
    if isinstance(disks, str):
        disks = [disks]
    for d in disks:
        if VM_DISK.search(str(d)):
            markers.append('disk="%s"' % d)
    video = info.get('video') or []
    if isinstance(video, str):
        video = [video]
    for v in video:
        if VM_VENDORS.search(str(v)) or 'virtual' in str(v).lower():
            markers.append('video="%s"' % v)
    if markers:
        add('WARN', 'vm-markers', '%d VM marker(s): %s' % (len(markers), '; '.join(markers[:6])))
    else:
        add('PASS', 'vm-markers', 'no static VM markers in SMBIOS/board/disk/video')
    hd = info.get('hdplayer') or []
    if isinstance(hd, int):
        hd = [hd]
    if hd:
        add('INFO', 'session', 'HD-Player.exe running (pid %s)' % ', '.join(str(x) for x in hd))
    else:
        add('INFO', 'session', 'HD-Player.exe not running')


def check_mft():
    if not is_admin():
        add('WARN', 'mft', 'not elevated - raw $MFT scan skipped (delete-history may exist)')
        return
    try:
        res = scan_mft(ARTIFACT_RES)
    except Exception as e:
        add('WARN', 'mft', 'MFT scan failed: %s' % e)
        return
    if res['hits']:
        for h in res['hits']:
            state = 'in-use' if h['in_use'] else 'DELETED'
            add('FAIL', 'mft', 'record %d: %s (%s, created %s, modified %s%s)' % (
                h['record'], h['name'], state, h['created'], h['modified'],
                (', parent ' + h['parent_name']) if h['parent_name'] else ''))
        add('INFO', 'mft', 'parsed %d FILE records (%d slots); %d artifact name(s) found - use a clean VM snapshot or throwaway session disk' % (
            res['scanned'], res['total_records'], len(res['hits'])))
    else:
        add('PASS', 'mft', 'parsed %d FILE records (%d slots); no OCEAN-*.EXE / OceanGraper.sys / .oceancache names' % (
            res['scanned'], res['total_records']))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default=None, help='directory holding ocean_shield.sys / ocean_ctl.exe')
    ap.add_argument('--no-mft', action='store_true')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    add('INFO', 'host', 'computer=%s user=%s elevated=%s' % (os.environ.get('COMPUTERNAME', '?'), os.environ.get('USERNAME', '?'), is_admin()))
    check_load_path()
    check_binaries(args.root)
    check_artifacts()
    check_network()
    check_vm_markers()
    if not args.no_mft:
        check_mft()

    fails = sum(1 for r in RESULTS if r['status'] == 'FAIL')
    warns = sum(1 for r in RESULTS if r['status'] == 'WARN')
    if args.json:
        print(json.dumps({'results': RESULTS, 'fails': fails, 'warns': warns}, indent=2))
    else:
        print('== ocean preflight ==')
        for r in RESULTS:
            print('[%s] %-10s %s' % (r['status'], r['area'], r['msg']))
        print('== %d FAIL, %d WARN ==' % (fails, warns))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
