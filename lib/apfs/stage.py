"""Host-side helpers for staging APFS trees without hdiutil.

`stream_image` builds a tar stream directly from a DMG/raw APFS container (the
single volume it holds), and `extract_tree` copies selected subtrees to disk
while recording the metadata (mode/owner/symlink target/device number) that
Windows filesystems cannot store.  `stream_directory` turns such an extract
back into an exact tar stream, so a tree extracted on Windows and uploaded to
the phone keeps its original names and permissions.

Pure Python; used by dualboot.py when macOS tools are unavailable.
"""
import json
import os
import struct
import tarfile

from . import reader

__all__ = [
    'MANIFEST_NAME', 'open_volume', 'stream_image', 'extract_tree',
    'read_manifest', 'write_manifest', 'stream_directory', 'apparent_kb',
    'list_directory', 'read_file', 'read_files',
]

MANIFEST_NAME = '.dualboot-manifest.json'


def open_volume(source):
    """Open an image and return its only APFS volume (caller must close the container)."""
    container = reader.open_image(source)
    try:
        volumes = container.volumes()
        if len(volumes) != 1:
            raise reader.APFSError('%s has %d APFS volumes; expected exactly one'
                                   % (source, len(volumes)))
        return container, volumes[0]
    except BaseException:
        container.close()
        raise


def stream_image(source, fileobj, **kwargs):
    """Write the image's volume as a tar stream to `fileobj`."""
    container, volume = open_volume(source)
    try:
        return volume.write_tar(fileobj, **kwargs)
    finally:
        container.close()


def manifest_path(directory):
    return os.path.join(directory, MANIFEST_NAME)


def write_manifest(directory, entries):
    path = manifest_path(directory)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'version': 1, 'entries': entries}, f)
    os.replace(tmp, path)


def read_manifest(directory):
    """The entries recorded by extract_tree, or None if the directory was not extracted here."""
    path = manifest_path(directory)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    entries = data.get('entries') if isinstance(data, dict) else None
    return entries if isinstance(entries, list) else None


def extract_tree(source, dest, paths=None, progress=None):
    """Extract the image's tree (or `paths`) under `dest` and write the manifest."""
    os.makedirs(dest, exist_ok=True)
    container, volume = open_volume(source)
    try:
        entries = volume.extract(dest, paths=paths, progress=progress)
    finally:
        container.close()
    write_manifest(dest, entries)
    return entries


def _match(rel, wanted, excluded):
    if excluded and any(rel == e or rel.startswith(e + '/') for e in excluded):
        return False
    if wanted is None:
        return True
    return any(rel == w or rel.startswith(w + '/') or w.startswith(rel + '/')
               for w in wanted)


def _clean(paths):
    return [p.strip('/') for p in paths] if paths is not None else None


def stream_directory(directory, fileobj, manifest=None, paths=None, prefix='',
                     excludes=(), strip='', progress=None):
    """Tar a directory extracted by extract_tree, restoring original names/metadata.

    Without a manifest this falls back to plain `tarfile` metadata (only useful
    on POSIX hosts, where the on-disk metadata is already right).
    """
    wanted = _clean(paths)
    excluded = [e for e in (_clean(excludes) or []) if e]
    strip = strip.strip('/')
    entries = manifest
    with tarfile.open(fileobj=fileobj, mode='w|', format=tarfile.PAX_FORMAT) as tar:
        if entries is None:
            for root, dirs, files in os.walk(directory):
                dirs.sort()
                rel_root = os.path.relpath(root, directory).replace(os.sep, '/')
                if rel_root == '.':
                    rel_root = ''
                for name in dirs + files:
                    rel = (rel_root + '/' + name) if rel_root else name
                    if not _match(rel, wanted, excluded):
                        continue
                    if strip:
                        if not rel.startswith(strip + '/'):
                            continue
                        rel = rel[len(strip) + 1:]
                    target = os.path.join(root, name)
                    tar.add(target, arcname='/'.join(x for x in (prefix.strip('/'), rel) if x),
                            recursive=False)
            return
        count = 0
        for entry in entries:
            rel = entry.get('path', '')
            if not _match(rel, wanted, excluded):
                continue
            stored = rel
            if strip:
                # ancestors and siblings of the stripped path are not part of the stream (tar -C semantics)
                if not rel.startswith(strip + '/'):
                    continue
                stored = rel[len(strip) + 1:]
            if not stored:
                continue
            name = '/'.join(x for x in (prefix.strip('/'), stored) if x)
            tarinfo = tarfile.TarInfo(name)
            tarinfo.mode = int(entry.get('mode', 0o644)) & 0o7777
            tarinfo.mtime = int(entry.get('mtime', 0))
            tarinfo.uid = int(entry.get('uid', 0))
            tarinfo.gid = int(entry.get('gid', 0))
            kind = entry.get('kind')
            local = os.path.join(directory, *entry.get('local', rel).split('/'))
            if kind == 'dir':
                tarinfo.type = tarfile.DIRTYPE
                tar.addfile(tarinfo)
            elif kind == 'symlink':
                tarinfo.type = tarfile.SYMTYPE
                tarinfo.linkname = entry.get('link', '')
                tar.addfile(tarinfo)
            elif kind == 'file':
                try:
                    size = os.path.getsize(local)
                    with open(local, 'rb') as f:
                        tarinfo.size = size
                        tar.addfile(tarinfo, f)
                except OSError as e:
                    raise reader.APFSError('cannot read %s: %s' % (local, e))
            elif 'rdev' in entry:
                dev = int(entry['rdev'])
                tarinfo.devmajor = (dev >> 24) & 0xFF
                tarinfo.devminor = dev & 0xFFFFFF
                mode = int(entry.get('mode', 0)) & 0o170000
                if mode == reader.S_IFIFO:
                    tarinfo.type = tarfile.FIFOTYPE
                elif mode == reader.S_IFCHR:
                    tarinfo.type = tarfile.CHRTYPE
                elif mode == reader.S_IFBLK:
                    tarinfo.type = tarfile.BLKTYPE
                else:
                    continue
                tar.addfile(tarinfo)
            count += 1
            if progress:
                progress(count, rel)


def apparent_kb(source, paths=None):
    """Apparent size in KiB of the selected files (the `du -skA` the OS2 space check wants)."""
    wanted = _clean(paths)
    total = 0
    container, volume = open_volume(source)
    try:
        for path, info in volume.walk():
            rel = '' if path == '/' else path
            if wanted is not None and not _match(rel, wanted, ()):
                continue
            if info.is_file:
                total += info.size
            elif info.is_symlink:
                total += len(volume.xattr(info.inode, reader.XATTR_SYMLINK) or b'')
    finally:
        container.close()
    return (total + 1023) // 1024


def list_directory(source, path):
    """[(name, FileInfo)] for a directory in the image (for reading Info.plist files)."""
    container, volume = open_volume(source)
    try:
        inode = volume.lookup(path)
        if inode is None:
            return []
        out = []
        for entry in volume.list_dir(inode):
            info = volume.stat(entry.inode)
            if info is not None:
                out.append((entry.name, info))
        return out
    finally:
        container.close()


def read_file(source, path):
    """The contents of one file in the image."""
    container, volume = open_volume(source)
    try:
        return volume.read_path(path)
    finally:
        container.close()


def read_files(source, paths):
    """{path: bytes or None} for several files, opening the image only once."""
    out = {}
    container, volume = open_volume(source)
    try:
        for path in paths:
            try:
                out[path] = volume.read_path(path)
            except reader.APFSError:
                out[path] = None
    finally:
        container.close()
    return out
