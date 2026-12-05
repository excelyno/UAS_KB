#!/bin/bash
# Pasang lab Waskita di VPS. Aman diulang. Jalankan sebagai root dari /opt/waskita-lab.
# Pembongkar: teardown_vps.sh
set -euo pipefail
cd "$(dirname "$0")"
LABPASS=waskita123

# 1. jaringan docker lab: setiap container dapat IP sendiri 172.30.x.x
docker network inspect labnet >/dev/null 2>&1 || \
  docker network create --subnet 172.30.0.0/16 --gateway 172.30.0.1 labnet

# 2. akun korban berpassword lemah + sudo terbatas (hanya perintah tak berbahaya)
id labuser >/dev/null 2>&1 || useradd -m -s /bin/bash labuser
echo "labuser:$LABPASS" | chpasswd
echo 'labuser ALL=(root) NOPASSWD: /usr/bin/id, /usr/bin/uptime, /usr/bin/cat /etc/hostname' > /etc/sudoers.d/waskita-lab
chmod 440 /etc/sudoers.d/waskita-lab
visudo -cf /etc/sudoers.d/waskita-lab

# 3. KEAMANAN: password labuser hanya diterima dari jaringan lab, bukan dari internet
if ! grep -q "BEGIN waskita-lab" /etc/ssh/sshd_config; then
  cat >> /etc/ssh/sshd_config <<'EOF'
# BEGIN waskita-lab
Match User labuser Address !172.30.0.0/16,*
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication no
# END waskita-lab
EOF
fi
sshd -t
[ "$(sshd -T -C user=labuser,addr=8.8.8.8,host=x | awk '/^passwordauthentication/{print $2}')" = no ]
[ "$(sshd -T -C user=labuser,addr=172.30.1.5,host=x | awk '/^passwordauthentication/{print $2}')" = yes ]
[ "$(sshd -T -C user=root,addr=8.8.8.8,host=x | awk '/^passwordauthentication/{print $2}')" = yes ]  # root tidak berubah
systemctl reload ssh

# 4. DVWA, hanya di jaringan lab (tidak ada port yang dibuka ke publik)
docker inspect lab-dvwa >/dev/null 2>&1 || \
  docker run -d --name lab-dvwa --network labnet --ip 172.30.255.10 --restart unless-stopped vulnerables/web-dvwa
for i in $(seq 30); do curl -sf -o /dev/null http://172.30.255.10/login.php && break; sleep 2; done
J=$(mktemp)
T=$(curl -s -c "$J" http://172.30.255.10/setup.php | grep -o "user_token' value='[a-f0-9]*" | cut -d"'" -f3)
curl -s -b "$J" -o /dev/null -d "create_db=Create+%2F+Reset+Database&user_token=$T" http://172.30.255.10/setup.php

# 5. nginx: /dvwa/ diteruskan ke DVWA, hanya untuk 172.30.0.0/16 (lainnya 403)
cat > /etc/nginx/snippets/waskita-lab.conf <<'EOF'
location /dvwa/ {
    allow 172.30.0.0/16;
    deny all;
    proxy_pass http://172.30.255.10/;
    proxy_set_header Host $host;
}
EOF
grep -q "waskita-lab.conf" /etc/nginx/sites-enabled/default || \
  sed -i '0,/server_name _;/s//server_name _;\n\tinclude snippets\/waskita-lab.conf;/' /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx

# 6. image penyerang / bot / user normal
docker build -q -t waskita-lab . >/dev/null
echo "LAB SIAP"
