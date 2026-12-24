#!/usr/local/bin/python3.13
"""Hand an already created FreeBSD TUN to an unprivileged tun2socks worker."""

import os
import pwd
import re
import stat
import sys


def main():
    if len(sys.argv) != 4:
        raise SystemExit('Usage: tun_bridge.py tunN /absolute/tun2socks port')
    interface, binary, port = sys.argv[1:]
    if not re.fullmatch(r'tun(?:20[0-7]|21[1-9])', interface):
        raise SystemExit('Invalid managed TUN interface')
    if not re.fullmatch(r'472[2-3][0-9]', port) or int(port) != 47220 + int(interface[3:]) - 200:
        raise SystemExit('Invalid managed SOCKS port')
    if not binary.startswith('/usr/local/') or os.path.islink(binary):
        raise SystemExit('Invalid tun2socks binary')
    info = os.stat(binary)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit('Unsafe tun2socks binary')

    device = '/dev/' + interface
    fd = os.open(device, os.O_RDWR | os.O_NOFOLLOW)
    if not stat.S_ISCHR(os.fstat(fd).st_mode):
        raise SystemExit('Invalid TUN device')
    os.set_inheritable(fd, True)
    worker = pwd.getpwnam('_blankvpn')
    os.setgroups([])
    os.setgid(worker.pw_gid)
    os.setuid(worker.pw_uid)
    os.execve(binary, [binary, '--device', 'fd://' + str(fd),
                       '--proxy', 'socks5://127.0.0.1:' + port,
                       '--loglevel', 'error', '--mtu', '1400'],
              {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/nonexistent'})


if __name__ == '__main__':
    main()
