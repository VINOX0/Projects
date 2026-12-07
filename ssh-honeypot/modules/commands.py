#!/usr/bin/env python3
"""Fake command responses for command-emulation mode (optional extension)."""

FAKE_COMMANDS = {
    "ls": "bin  boot  dev  etc  home  lib  lib64  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var",
    "pwd": "/home/root",
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "uname -a": "Linux honeypot 5.15.0 #1 SMP Ubuntu 22.04",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:admin:/home/admin:/bin/bash\n",
    "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.0.99  netmask 255.255.255.0",
    "help": "Available commands: ls, pwd, whoami, id, uname -a, cat /etc/passwd, ifconfig",
}