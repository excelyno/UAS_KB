"""User normal: browsing web, login DVWA, login SSH (kadang salah ketik sekali).
python3 usersim.py --minutes 30 [--burst]   (--burst = lonjakan pengunjung sah)"""
import argparse
import http.cookiejar
import random
import re
import subprocess
import time
import urllib.request

HOST = "172.30.0.1"
BASE = f"http://{HOST}"
PASSWORD = "waskita123"
PAGES = ["/", "/dvwa/login.php", "/dvwa/dvwa/css/login.css", "/dvwa/dvwa/images/login_logo.png", "/dvwa/favicon.ico"]
UA = random.choice([
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
])


def opener():
    o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    o.addheaders = [("User-Agent", UA)]
    return o


def get(o, path):
    try:
        return o.open(BASE + path, timeout=10).read().decode(errors="replace")
    except Exception:
        return ""


def dvwa_session(o):
    page = get(o, "/dvwa/login.php")
    tok = re.search(r"user_token' value='(\w+)'", page)
    data = f"username=admin&password=password&Login=Login&user_token={tok.group(1) if tok else ''}".encode()
    try:
        o.open(BASE + "/dvwa/login.php", data=data, timeout=10).read()
    except Exception:
        pass
    for p in ("/dvwa/index.php", "/dvwa/about.php", "/dvwa/instructions.php"):
        get(o, p)
        time.sleep(random.uniform(1, 4))


def ssh(pw, cmd="uptime"):
    subprocess.run(["sshpass", "-p", pw, "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "ConnectTimeout=8", "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
                    f"labuser@{HOST}", cmd], capture_output=True, timeout=30)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--minutes", type=float, default=30)
    a.add_argument("--burst", action="store_true")
    a = a.parse_args()
    end = time.time() + a.minutes * 60
    o = opener()
    while time.time() < end:
        r = random.random()
        if a.burst:
            get(o, random.choice(PAGES))
            time.sleep(random.uniform(0.3, 1.5))
            continue
        if r < 0.70:
            get(o, random.choice(PAGES))
        elif r < 0.82:
            dvwa_session(o)
        elif r < 0.95:
            ssh(PASSWORD)
        else:
            ssh("salah" + str(random.randint(1, 99)))  # salah ketik sekali, lalu benar
            ssh(PASSWORD)
        time.sleep(random.uniform(4, 25))


if __name__ == "__main__":
    main()
