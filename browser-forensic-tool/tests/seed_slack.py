"""Test fixture: plant residual bytes in the file slack of a file inside a raw
image, simulating data left behind by an earlier, larger version of the file."""
import sys

import pytsk3


def seed(image, path, payload: bytes):
    img = pytsk3.Img_Info(image)
    fs = pytsk3.FS_Info(img)
    f = fs.open(path)
    size, bs = f.info.meta.size, fs.info.block_size
    runs = [(r.offset, r.addr, r.len) for a in f for r in a if a.info.type in (
        pytsk3.TSK_FS_ATTR_TYPE_DEFAULT, pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA)]
    blocks = [addr + k for _o, addr, ln in sorted(runs) for k in range(ln)]
    last = blocks[size // bs]
    off = last * bs + size % bs
    
    with open(image, "r+b") as fh:
        fh.seek(off)
        fh.write(payload)
    return off


if __name__ == "__main__":
    print(seed(sys.argv[1], sys.argv[2], sys.argv[3].encode()))
