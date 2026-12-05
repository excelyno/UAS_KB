#!/bin/sh
# Login DVWA (admin/password), cetak "PHPSESSID=..." untuk dipakai curl/sqlmap.
J=$(mktemp)
T=$(curl -s -c "$J" http://172.30.0.1/dvwa/login.php | grep -o "user_token' value='[a-f0-9]*" | cut -d"'" -f3)
curl -s -b "$J" -c "$J" -o /dev/null -d "username=admin&password=password&Login=Login&user_token=$T" http://172.30.0.1/dvwa/login.php
awk '/PHPSESSID/{print "PHPSESSID="$7}' "$J" | tail -1
