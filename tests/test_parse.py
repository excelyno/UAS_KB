from waskita.engine.parse import parse_line

NOW = 1_795_000_000.0


def test_failed_password_rfc5424():
    ev, st = parse_line("<38>1 2026-11-20T10:15:22.120+07:00 target-01 sshd 812 - - "
                        "Failed password for root from 192.168.56.140 port 51234 ssh2", NOW)
    assert st == "ok"
    assert ev.action == "auth_fail" and ev.src_ip == "192.168.56.140" and ev.user == "root"
    assert ev.host == "target-01"


def test_invalid_user_bsd():
    ev, st = parse_line("Nov 20 10:15:22 target-01 sshd[812]: Failed password for invalid user oracle "
                        "from 10.0.0.9 port 4242 ssh2", NOW)
    assert st == "ok" and ev.invalid and ev.user == "oracle"


def test_injeksi_ip_lewat_username():
    line = ("<38>1 2026-11-20T10:15:22+07:00 t sshd 1 - - Failed password for invalid user "
            "x from 10.9.9.9 port 1 from 192.168.56.10 port 4242 ssh2")
    ev, st = parse_line(line, NOW)
    assert st == "ok"
    assert ev.src_ip == "192.168.56.10"


def test_karakter_kontrol_ditolak():
    ev, st = parse_line("Nov 20 10:15:22 t sshd[1]: Failed password for a\x1bb from 1.2.3.4 port 1 ssh2", NOW)
    assert ev is None and st == "control_char"


def test_nginx_double_encoding_dan_lowercase():
    line = ('<190>1 2026-11-20T10:15:22+07:00 target-01 nginx_access - - - 192.168.56.150 - - '
            '[2026-11-20T10:15:22+07:00] "GET /dvwa/fi/?page=%252e%252e%252FETC%252Fpasswd HTTP/1.1" '
            '200 512 "-" "curl/8.5.0" 0.004')
    ev, st = parse_line(line, NOW)
    assert st == "ok"
    assert ev.query == "page=../etc/passwd"
    assert ev.req_time == 0.004 and ev.status == 200


def test_nginx_combined_mentah():
    line = ('192.168.56.150 - - [20/Nov/2026:10:15:22 +0700] "GET /index.php HTTP/1.1" 404 153 '
            '"-" "Mozilla/5.0"')
    ev, st = parse_line(line, NOW)
    assert st == "ok" and ev.status == 404 and ev.req_time is None


def test_sudo():
    ev, st = parse_line("<85>1 2026-11-20T10:20:00+07:00 target-01 sudo - - - "
                        "   admin : TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow", NOW)
    assert st == "ok" and ev.action == "sudo_cmd" and ev.user == "admin"
