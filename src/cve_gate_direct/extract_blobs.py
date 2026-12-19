# SPDX-License-Identifier: Apache-2.0
# Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU.
import struct, os, hashlib

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))
p = os.path.join(ROOT, 'bin', 'cve_gate.so')
d = open(p, 'rb').read()

shoff = struct.unpack_from('<Q', d, 40)[0]
shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 58)
secs = []
for i in range(shnum):
    o = shoff + i * shentsize
    name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', d, o)
    secs.append(dict(name=name, type=typ, addr=addr, off=off, size=size, link=link, entsize=entsize))
shstr = secs[shstrndx]
ss = d[shstr['off']:shstr['off'] + shstr['size']]
def nm(n):
    e = ss.find(b'\0', n)
    return ss[n:e].decode('ascii', 'ignore')
for s in secs:
    s['sname'] = nm(s['name'])

symtab = next((s for s in secs if s['type'] == 2), None)
strtab = secs[symtab['link']]
strs = d[strtab['off']:strtab['off'] + strtab['size']]
want = {'embedded_exp64_start', 'embedded_exp64_end', 'embedded_hu_start', 'embedded_hu_end'}
found = {}
for i in range(symtab['size'] // symtab['entsize']):
    o = symtab['off'] + i * symtab['entsize']
    st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', d, o)
    e = strs.find(b'\0', st_name)
    name = strs[st_name:e].decode('ascii', 'ignore')
    if name in want:
        found[name] = (st_value, st_size)
        print('%-28s value=0x%x size=%d shndx=%d' % (name, st_value, st_size, st_shndx))

def v2o(v):
    for s in secs:
        if s['addr'] and s['addr'] <= v < s['addr'] + s['size'] and s['type'] != 8:
            return s['off'] + (v - s['addr'])
    phoff = struct.unpack_from('<Q', d, 32)[0]
    phentsize, phnum = struct.unpack_from('<HH', d, 54)
    for i in range(phnum):
        o = phoff + i * phentsize
        typ, flags, poff, vaddr, paddr, fsz, msz, align = struct.unpack_from('<IIQQQQQQ', d, o)
        if typ == 1 and vaddr <= v < vaddr + fsz:
            return poff + (v - vaddr)
    return None

outbase = os.path.join(BASE, 'build', 'embed')
os.makedirs(outbase, exist_ok=True)
for a, b, fn in [('embedded_exp64_start', 'embedded_exp64_end', 'cve_exp64_arm64'),
                 ('embedded_hu_start', 'embedded_hu_end', 'hu_arm64')]:
    if a in found and b in found:
        va = found[a][0]
        vb = found[b][0]
        ln = vb - va
        off = v2o(va)
        blob = d[off:off + ln]
        fp = os.path.join(outbase, fn)
        open(fp, 'wb').write(blob)
        print('EXTRACT %s: len=%d off=0x%x md5=%s' % (fn, ln, off, hashlib.md5(blob).hexdigest()))
    else:
        print('MISSING', a, b)
