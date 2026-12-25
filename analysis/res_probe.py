import pefile, sys, re, struct, json

p = sys.argv[1] if len(sys.argv) > 1 else 'C:/Users/m/Downloads/Ocean-O4Q7Q5T3.exe'
data = open(p, 'rb').read()
pe = pefile.PE(p)

# Version info + manifest
if hasattr(pe, 'FileInfo'):
    for fi in pe.FileInfo:
        for entry in fi:
            if hasattr(entry, 'StringTable'):
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        print('VER', k.decode(errors='replace'), '=', v.decode(errors='replace'))

# Overlay bytes head
ov = pe.get_overlay_data_start_offset()
ovd = data[ov:]
print('overlay len', len(ovd), 'head', ovd[:64].hex(), 'ascii', re.sub(rb'[^\x20-\x7e]', b'.', ovd[:200]))

# BMP-ish resources 14 - PNGs? print header hex
# Strings scan: ASCII + UTF-16
def ascii_strings(b, mn=6):
    return re.findall(rb'[\x20-\x7e]{%d,}' % mn, b)
def wide_strings(b, mn=5):
    return [m.decode('utf-16le', errors='replace') for m in re.findall(rb'(?:[\x20-\x7e]\x00){%d,}' % mn, b)]

a = ascii_strings(data, 8)
print('ascii strings >=8:', len(a))
w = wide_strings(data, 6)
print('wide strings >=6:', len(w))

kw = re.compile(rb'(?i)ocean|driver|\.sys|\\\\.\\|DeviceIoControl|NtQuery|heartbeat|hwid|ban|detect|scan|debugger|vmware|vbox|hyper|inject|dll|process|handle|token|privilege|admin|update|panel|auth|license|key|token|websocket|socket|http|api\.|discord|telegram|winver|serial|disk|smbios|bios|mac|gpu|driver|kdmapper|mapper|core|shield|sentinel|guard|protect', re.I)
hits = [s for s in a if kw.search(s)]
print('--- keyword ascii strings ---', len(hits))
seen = set()
for s in hits:
    t = s.decode(errors='replace')
    if t in seen: continue
    seen.add(t)
    if len(t) < 300:
        print(t)
