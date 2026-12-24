FROM ubuntu:24.04
# Retry: an Ubuntu mirror mid-sync can list a package it can't serve yet (404) for a few minutes.
RUN for i in 1 2 3 4 5; do apt-get update && apt-get install -y --no-install-recommends \
        openssh-server sudo cron curl wget libcap2-bin python3 findutils less && break; \
      [ "$i" = 5 ] && exit 1; echo "apt failed, retrying in 30s ($i/5)"; sleep 30; done \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /opt/scripts /var/www/html
RUN useradd -m -s /bin/bash guest && echo 'guest:guest' | chpasswd \
 && useradd -m -s /bin/bash anna && echo 'anna:anna' | chpasswd
# sudo: find is a root shell; the service line has fixed arguments; bash runs as anna, not root
RUN printf '%s\n' 'guest ALL=(root) NOPASSWD: /usr/bin/find' \
        'guest ALL=(root) NOPASSWD: /usr/sbin/service ssh status' \
        'guest ALL=(anna) NOPASSWD: /bin/bash' > /etc/sudoers.d/guest
# SUID that only reads files, a capability, and a password in a config
RUN chmod u+s /usr/bin/base64 \
 && cp /usr/bin/python3.12 /usr/local/bin/python3.12 && setcap cap_setuid+ep /usr/local/bin/python3.12 \
 && echo "<?php \$password = 'lab-only';" > /var/www/html/config.php
# cron: an editable script, a missing one in a writable folder, and decoys (/ and /dev/null)
RUN printf '#!/bin/bash\ntrue\n' > /opt/scripts/cleanup.sh && chmod 777 /opt/scripts/cleanup.sh \
 && printf '%s\n' '* * * * * root /opt/scripts/cleanup.sh' '*/5 * * * * root /tmp/gone.sh' \
        '0 3 * * * root cd / && /usr/bin/true > /dev/null 2>&1' \
        '*/5 * * * * root /opt/scripts/backup.sh' > /etc/cron.d/lab
# a root job that runs tar on * in a folder guest can write to; one in a folder guest can't
RUN printf '#!/bin/sh\ncd /home/guest\ntar czf /var/backups/guest.tar.gz *\ncd /etc/ssh && tar czf /root/ssh.tgz *\n' \
        > /opt/scripts/backup.sh && chmod 755 /opt/scripts/backup.sh
# a SUID program owned by anna, not root; a VPN config that names a login file without the word "password" in it
RUN cp /usr/bin/id /usr/local/bin/whoruns && chown anna /usr/local/bin/whoruns && chmod 4755 /usr/local/bin/whoruns \
 && mkdir -p /etc/openvpn && printf 'anna\nlab-only\n' > /etc/openvpn/login.txt \
 && printf 'client\nauth-user-pass /etc/openvpn/login.txt\n' > /home/guest/lab.ovpn
EXPOSE 22
CMD ["sh", "-c", "cron && exec /usr/sbin/sshd -D -e"]
