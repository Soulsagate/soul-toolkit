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
        '0 3 * * * root cd / && /usr/bin/true > /dev/null 2>&1' > /etc/cron.d/lab
EXPOSE 22
CMD ["sh", "-c", "cron && exec /usr/sbin/sshd -D -e"]
