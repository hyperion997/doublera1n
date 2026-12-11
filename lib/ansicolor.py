import os


def enable_vt():
    if os.name != 'nt':
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        return bool(k32.SetConsoleMode(h, mode.value | 0x0004))
    except Exception:
        return False


ANSI = enable_vt()


def tolerate_unencodable_output():
    import sys
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is not None:
            try:
                reconfigure(errors='backslashreplace')
            except (ValueError, OSError):
                pass


RESET = '\033[0m' if ANSI else ''
BOLD = '\033[1m' if ANSI else ''
GREEN = '\033[1;32m' if ANSI else ''
RED = '\033[1;31m' if ANSI else ''
YELLOW = '\033[1;33m' if ANSI else ''
CYAN = '\033[1;36m' if ANSI else ''
MAGENTA = '\033[1;35m' if ANSI else ''
