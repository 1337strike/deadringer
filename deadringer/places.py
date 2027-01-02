"""What a directory or a file stands for on a real host.

`Places` tells the sensor to mark some directories. Every file below one then carries its class (user, config,
scratch), the same classes that the recordings of the script generator have; the nearest marked directory counts.
Files below none of them, such as libraries in /usr, are "other": every program reads some, which says nothing
about what it is up to.

SECRETS are files that few programs have a reason to open. The sensor reports each open of one apart. Both come from
the LSM hooks, so it makes no difference whether a program used a system call or io_uring.
"""

import glob
import os

ROOTS = {"user": ["/home", "/root", "/srv", "/var/www"],
         "config": ["/etc"],
         "scratch": ["/tmp", "/var/tmp", "/var/log", "/var/cache", "/run", "/dev/shm"]}
SECRETS = ["/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/sudoers", "/etc/ssh/ssh_host_*_key",
           "/etc/ssl/private", "/etc/krb5.keytab", "/root/.ssh", "/home/*/.ssh", "/root/.aws", "/home/*/.aws",
           "/root/.gnupg", "/home/*/.gnupg", "/home/*/.kube", "/root/.kube"]
# Round 6 of E11: where other credentials live. Tokens and passwords of tools, password stores and keyrings, and the
# files in which browsers keep saved logins and cookies.
for _home in ("/root", "/home/*"):
    SECRETS += [f"{_home}/{x}" for x in (
        ".netrc", ".git-credentials", ".pgpass", ".my.cnf", ".vault-token", ".docker/config.json", ".config/gh/hosts.yml",
        ".config/gcloud", ".azure", ".password-store", ".local/share/keyrings", ".mozilla/firefox/*/logins.json",
        ".mozilla/firefox/*/key4.db", ".mozilla/firefox/*/cookies.sqlite", ".config/google-chrome/*/Login Data",
        ".config/google-chrome/*/Cookies", ".config/chromium/*/Login Data", ".config/chromium/*/Cookies",
        ".config/BraveSoftware/Brave-Browser/*/Login Data", ".config/BraveSoftware/Brave-Browser/*/Cookies")]


class Places:
    """Marks the directories of `roots` and the files of `secrets` in a sensor, and names what it reports."""

    def __init__(self, sensor, roots=None, secrets=()):
        self.sensor, self.roots, self.patterns = sensor, ROOTS if roots is None else roots, list(secrets)
        self.names, self.known = {}, {}  # number -> (class, path or None); path -> (inode, device) when marked
        self.refresh()

    def mark(self, path, cls, secret=False):
        """False if the path does not exist. A file that was replaced since (/etc/shadow is) is marked again."""
        path = os.path.realpath(path)
        try:
            s = os.stat(path)
        except OSError:
            return False
        if self.known.get(path) != (s.st_ino, s.st_dev):
            n = len(self.names) + 1
            self.names[n] = (cls, path if secret else None)
            if not self.sensor.mark(n, path, secret):
                return False
            self.known[path] = (s.st_ino, s.st_dev)
        return True

    def refresh(self):
        for cls, paths in self.roots.items():
            for p in paths:
                self.mark(p, cls)
        for pattern in self.patterns:
            for p in glob.glob(pattern):
                self.mark(p, "config" if p.startswith("/etc") else "user", True)

    def __call__(self, number):
        """Class of a file, from the number the sensor reports. Sockets (PLACE_NET) are "other", as before round 6."""
        return self.names[number & 0x7fffffff][0] if number & 0x7fffffff in self.names else "other"

    def path(self, number):
        return self.names.get(number & 0x7fffffff, ("", str(number)))[1]
