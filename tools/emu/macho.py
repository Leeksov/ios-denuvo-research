"""Minimal Mach-O 64 parser — enough for loading bqmhouj into Unicorn."""
import struct
from collections import namedtuple

Seg = namedtuple('Seg', 'name vmaddr vmsize fileoff filesize maxprot initprot sects')
Sect = namedtuple('Sect', 'segname sectname addr size offset')
BindEntry = namedtuple('BindEntry', 'seg_off lib symbol type addend')

LC_SEGMENT_64       = 0x19
LC_DYSYMTAB         = 0x0B
LC_DYLD_INFO        = 0x22
LC_DYLD_INFO_ONLY   = 0x80000022
LC_LOAD_DYLIB       = 0x0C
LC_SYMTAB           = 0x02

# Bind opcodes
BIND_OPCODE_MASK                                 = 0xF0
BIND_IMMEDIATE_MASK                              = 0x0F
BIND_OPCODE_DONE                                 = 0x00
BIND_OPCODE_SET_DYLIB_ORDINAL_IMM                = 0x10
BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB               = 0x20
BIND_OPCODE_SET_DYLIB_SPECIAL_IMM                = 0x30
BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM        = 0x40
BIND_OPCODE_SET_TYPE_IMM                         = 0x50
BIND_OPCODE_SET_ADDEND_SLEB                      = 0x60
BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB          = 0x70
BIND_OPCODE_ADD_ADDR_ULEB                        = 0x80
BIND_OPCODE_DO_BIND                              = 0x90
BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB                = 0xA0
BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED          = 0xB0
BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB     = 0xC0


def _uleb(buf, o):
    r = 0; s = 0
    while True:
        b = buf[o]; o += 1
        r |= (b & 0x7f) << s
        if not (b & 0x80): break
        s += 7
    return r, o

def _sleb(buf, o):
    r = 0; s = 0
    while True:
        b = buf[o]; o += 1
        r |= (b & 0x7f) << s
        s += 7
        if not (b & 0x80):
            if b & 0x40:
                r -= (1 << s)
            break
    return r, o


class MachO:
    def __init__(self, path):
        with open(path, 'rb') as f:
            self.buf = f.read()
        magic, = struct.unpack_from('<I', self.buf, 0)
        assert magic == 0xFEEDFACF, f'expected MH_MAGIC_64, got {magic:#x}'
        self.cputype, self.cpusubtype, self.filetype, self.ncmds, self.sizeofcmds, self.flags = \
            struct.unpack_from('<IIIIII', self.buf, 4)
        self.segments = []
        self.sections = {}     # (segname, sectname) → Sect
        self.libs = ['']       # ordinal 1+
        self.binds = []        # bind entries
        self.lazy_binds = []
        self._parse()

    def _parse(self):
        off = 32
        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from('<II', self.buf, off)
            if cmd == LC_SEGMENT_64:
                name = self.buf[off+8:off+8+16].rstrip(b'\0').decode('latin-1')
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = \
                    struct.unpack_from('<QQQQIIII', self.buf, off+24)
                sect_off = off + 72
                sects = []
                for _i in range(nsects):
                    sectname = self.buf[sect_off:sect_off+16].rstrip(b'\0').decode('latin-1')
                    segname  = self.buf[sect_off+16:sect_off+32].rstrip(b'\0').decode('latin-1')
                    addr, size, fileoff_s, _align, _reloff, _nreloc, _flags = \
                        struct.unpack_from('<QQIIIII', self.buf, sect_off+32)
                    s = Sect(segname, sectname, addr, size, fileoff_s)
                    sects.append(s)
                    self.sections[(segname, sectname)] = s
                    sect_off += 80
                self.segments.append(Seg(name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, sects))
            elif cmd == LC_LOAD_DYLIB or cmd == 0x0D:  # LC_LOAD_*
                name_off, = struct.unpack_from('<I', self.buf, off+8)
                name = self.buf[off+name_off : off+cmdsize].split(b'\0', 1)[0].decode('latin-1')
                self.libs.append(name)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                (_rebase_off, _rebase_size,
                 bind_off, bind_size,
                 weak_off, weak_size,
                 lazy_off, lazy_size,
                 export_off, export_size) = struct.unpack_from('<IIIIIIIIII', self.buf, off+8)
                self.binds = self._parse_binds(bind_off, bind_size, lazy=False)
                self.lazy_binds = self._parse_binds(lazy_off, lazy_size, lazy=True)
            off += cmdsize

    def _parse_binds(self, off, size, lazy=False):
        out = []
        if size == 0:
            return out
        end = off + size
        cur_seg = 0
        cur_off = 0
        cur_sym = ''
        cur_lib = 0
        cur_type = 1  # POINTER
        cur_addend = 0
        while off < end:
            b = self.buf[off]; off += 1
            opc = b & BIND_OPCODE_MASK
            imm = b & BIND_IMMEDIATE_MASK
            if opc == BIND_OPCODE_DONE:
                if lazy:
                    cur_sym = ''
                    continue
                else:
                    break
            elif opc == BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
                cur_lib = imm
            elif opc == BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                cur_lib, off = _uleb(self.buf, off)
            elif opc == BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
                cur_lib = (imm | 0xF0) if imm else 0
            elif opc == BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
                e = off
                while self.buf[e] != 0:
                    e += 1
                cur_sym = self.buf[off:e].decode('latin-1')
                off = e + 1
            elif opc == BIND_OPCODE_SET_TYPE_IMM:
                cur_type = imm
            elif opc == BIND_OPCODE_SET_ADDEND_SLEB:
                cur_addend, off = _sleb(self.buf, off)
            elif opc == BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                cur_seg = imm
                cur_off, off = _uleb(self.buf, off)
            elif opc == BIND_OPCODE_ADD_ADDR_ULEB:
                d, off = _uleb(self.buf, off)
                cur_off += d
            elif opc == BIND_OPCODE_DO_BIND:
                addr = (self._seg_vmaddr(cur_seg)+cur_off) & 0xFFFFFFFFFFFFFFFF
                out.append(BindEntry(addr, cur_lib, cur_sym, cur_type, cur_addend))
                cur_off += 8
            elif opc == BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
                addr = (self._seg_vmaddr(cur_seg)+cur_off) & 0xFFFFFFFFFFFFFFFF
                out.append(BindEntry(addr, cur_lib, cur_sym, cur_type, cur_addend))
                cur_off += 8
                d, off = _uleb(self.buf, off)
                cur_off += d
            elif opc == BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
                addr = (self._seg_vmaddr(cur_seg)+cur_off) & 0xFFFFFFFFFFFFFFFF
                out.append(BindEntry(addr, cur_lib, cur_sym, cur_type, cur_addend))
                cur_off += 8 + imm*8
            elif opc == BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
                count, off = _uleb(self.buf, off)
                skip,  off = _uleb(self.buf, off)
                for _ in range(count):
                    addr = (self._seg_vmaddr(cur_seg)+cur_off) & 0xFFFFFFFFFFFFFFFF
                    out.append(BindEntry(addr, cur_lib, cur_sym, cur_type, cur_addend))
                    cur_off += 8 + skip
            else:
                raise ValueError(f'unknown bind opcode {opc:#x}')
        return out

    def _seg_vmaddr(self, idx):
        return self.segments[idx].vmaddr

    def get_section(self, segname, sectname):
        return self.sections.get((segname, sectname))

    def read_va(self, va, n):
        for s in self.segments:
            if s.vmaddr <= va < s.vmaddr + s.vmsize:
                fo = s.fileoff + (va - s.vmaddr)
                return self.buf[fo:fo+n]
        return b''
