"""Read only the two expected regular files without extracting the ZIP."""
import io
import stat
import struct
import sys
import zipfile

LIMITS = {"manifest.json": 4096, "staging-release.json": 8 * 1024 * 1024}


def read_files():
    data = sys.stdin.buffer.read(10 * 1024 * 1024 + 1)
    if len(data) > 10 * 1024 * 1024:
        raise ValueError
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) != len(LIMITS) or {entry.orig_filename for entry in entries} != LIMITS.keys():
            raise ValueError
        for name, limit in LIMITS.items():
            entry = archive.getinfo(name)
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if mode not in (0, stat.S_IFREG) or entry.flag_bits & 1:
                raise ValueError
            if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError
            if not 0 < entry.file_size <= limit:
                raise ValueError
            with archive.open(entry) as source:
                contents = source.read(limit + 1)
                if len(contents) != entry.file_size or source.read(1):
                    raise ValueError
                sys.stdout.buffer.write(struct.pack(">I", len(contents)))
                sys.stdout.buffer.write(contents)


try:
    read_files()
except Exception:
    sys.exit(1)
