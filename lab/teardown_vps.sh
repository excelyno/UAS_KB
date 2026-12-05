#!/bin/bash
# Bongkar lab: hapus akun labuser, aturan sshd & nginx, container & jaringan lab.
set -uo pipefail
docker ps -aq --filter name='^lab-' | xargs -r docker rm -f
docker network rm labnet 2>/dev/null
userdel -r labuser 2>/dev/null
rm -f /etc/sudoers.d/waskita-lab
sed -i '/# BEGIN waskita-lab/,/# END waskita-lab/d' /etc/ssh/sshd_config && sshd -t && systemctl reload ssh
sed -i '/include snippets\/waskita-lab.conf;/d' /etc/nginx/sites-enabled/default
rm -f /etc/nginx/snippets/waskita-lab.conf
nginx -t && systemctl reload nginx
echo "LAB DIBONGKAR (image waskita-lab dibiarkan; hapus: docker rmi waskita-lab)"
