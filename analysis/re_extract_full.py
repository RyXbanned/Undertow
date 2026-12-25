import os
﻿import struct, hashlib, os
dump=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'ocean_mem.dmp')
out=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vm_artifacts', 'OceanGraper.sys')
d=open(dump,'rb').read(); off=0x80cbe50
blob=d[off:off+0x5ca0]
print('head',blob[:2], 'end', blob[-16:].hex())
print('size',len(blob),'sha256',hashlib.sha256(blob).hexdigest())
open(out,'wb').write(blob)
# check security dir points to 0x3400, size 0x28a0 -> win cert table
print('cert at end:', blob[0x3400:0x3410].hex())
