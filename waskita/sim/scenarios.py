"""Skenario simulator: menghasilkan baris log seperti yang dikirim rsyslog server korban.

Format pengiriman sama dengan server asli (RFC 5424 lewat TCP), jadi Waskita
tidak bisa membedakan simulator dari server korban.
"""
from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass
from datetime import datetime
from typing import Awaitable, Callable
from urllib.parse import quote

Send = Callable[[str], Awaitable[None]]

HOST = "sim-target"
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
USERS = [("andi", "192.168.56.51"), ("budi", "192.168.56.52"), ("citra", "192.168.56.53"),
         ("dewi", "192.168.56.54"), ("eko", "192.168.56.55"), ("fajar", "192.168.56.56")]
PAGES = ["/", "/index.php", "/about", "/blog", "/blog/post-1", "/blog/post-2", "/contact",
         "/assets/app.css", "/assets/app.js", "/img/logo.png", "/search?q=jadwal+kuliah"]


def _ts() -> str:
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def syslog(app: str, msg: str, pri: int = 38) -> str:
    return f"<{pri}>1 {_ts()} {HOST} {app} {random.randint(1000, 65000)} - - {msg}"


def ssh(msg: str) -> str:
    return syslog("sshd", msg, 38)


def sudo(user: str, cmd: str) -> str:
    return syslog("sudo", f"   {user} : TTY=pts/1 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}", 85)


def web(ip: str, method: str, target: str, status: int, ua: str = BROWSER_UA,
        rt: float | None = None, size: int | None = None) -> str:
    rt = rt if rt is not None else random.uniform(0.001, 0.06)
    size = size if size is not None else random.randint(200, 9000)
    line = (f'{ip} - - [{datetime.now().astimezone().isoformat(timespec="seconds")}] '
            f'"{method} {target} HTTP/1.1" {status} {size} "-" "{ua}" {rt:.3f}')
    return syslog("nginx_access", line, 190)


def port() -> int:
    return random.randint(32768, 60999)


def attacker_ip() -> str:
    return f"192.168.56.{random.randint(110, 199)}"


# ---------------------------------------------------------------------------
async def login_ok(send: Send, user: str, ip: str) -> None:
    await send(ssh(f"Accepted password for {user} from {ip} port {port()} ssh2"))
    await send(ssh(f"pam_unix(sshd:session): session opened for user {user}(uid=1000) by (uid=0)"))


async def normal_traffic(send: Send, stop: asyncio.Event) -> None:
    """Trafik normal terus-menerus: jelajah web dan login SSH sesekali."""
    for user, ip in USERS:  # riwayat login supaya IP pengguna dikenal (N1)
        await login_ok(send, user, ip)
    next_ssh = asyncio.get_running_loop().time() + random.uniform(10, 25)
    while not stop.is_set():
        user, ip = random.choice(USERS)
        page = random.choice(PAGES)
        status = 404 if random.random() < 0.02 else 200
        await send(web(ip, "GET", page, status))
        now = asyncio.get_running_loop().time()
        if now >= next_ssh:
            user, ip = random.choice(USERS)
            if random.random() < 0.08:
                for _ in range(random.randint(1, 2)):
                    await send(ssh(f"Failed password for {user} from {ip} port {port()} ssh2"))
                    await asyncio.sleep(random.uniform(2, 5))
            await login_ok(send, user, ip)
            next_ssh = now + random.uniform(20, 45)
        await asyncio.sleep(random.uniform(0.4, 1.4))


async def recon_ssh(send: Send, ip: str) -> None:
    for i in range(10):
        kind = i % 3
        if kind == 0:
            await send(ssh(f"Did not receive identification string from {ip} port {port()}"))
        elif kind == 1:
            await send(ssh(f"banner exchange: Connection from {ip} port {port()}: invalid format"))
        else:
            await send(ssh(f"Connection closed by {ip} port {port()} [preauth]"))
        await asyncio.sleep(random.uniform(0.8, 2.0))


async def recon_web(send: Send, ip: str) -> None:
    ua = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)"
    paths = ["/.env", "/.git/config", "/phpmyadmin/", "/wp-admin/", "/server-status", "/backup.zip",
             "/admin.php", "/config.php.bak", "/cgi-bin/test.cgi", "/old/", "/test/", "/.htaccess"]
    for i in range(260):
        p = random.choice(paths) if i % 4 == 0 else f"/{random.choice(['a', 'b', 'c', 'x'])}{random.randint(1, 9999)}.php"
        await send(web(ip, "GET", p, 403 if p == "/.htaccess" else 404, ua))
        await asyncio.sleep(0.11)


async def bruteforce(send: Send, ip: str, seconds: float = 75, user: str = "root") -> int:
    loop = asyncio.get_running_loop()
    end = loop.time() + seconds
    n = 0
    while loop.time() < end:
        u = user if random.random() < 0.85 else random.choice(["admin", "ubuntu", "test"])
        await send(ssh(f"Failed password for {u} from {ip} port {port()} ssh2"))
        n += 1
        if n % 6 == 0:
            await send(ssh(f"Connection closed by authenticating user {u} {ip} port {port()} [preauth]"))
        await asyncio.sleep(random.uniform(0.15, 0.3))
    return n


async def spraying(send: Send, ip: str) -> None:
    names = ["admin", "oracle", "postgres", "test", "guest", "ftpuser", "deploy", "git", "jenkins",
             "pi", "support", "backup", "mysql", "user", "dev", "operator", "web", "www", "info", "sales"]
    for name in names:
        for _ in range(2):
            await send(ssh(f"Invalid user {name} from {ip} port {port()}"))
            await send(ssh(f"Failed password for invalid user {name} from {ip} port {port()} ssh2"))
            await asyncio.sleep(random.uniform(0.6, 1.2))


async def compromise(send: Send, ip: str) -> None:
    await bruteforce(send, ip, seconds=40, user="admin")
    await send(ssh(f"Accepted password for admin from {ip} port {port()} ssh2"))
    await send(ssh("pam_unix(sshd:session): session opened for user admin(uid=1001) by (uid=0)"))
    await asyncio.sleep(4)
    for cmd in ["/usr/bin/cat /etc/shadow", "/usr/sbin/useradd -m -s /bin/bash sysupdate",
                "/usr/sbin/usermod -aG sudo sysupdate"]:
        await send(sudo("admin", cmd))
        await asyncio.sleep(random.uniform(2, 4))


async def sqli(send: Send, ip: str) -> None:
    ua = "sqlmap/1.8.4#stable (https://sqlmap.org)"
    payloads = ["1' AND 1=1-- -", "1' OR 1=1-- -", "1' UNION SELECT NULL,NULL-- -",
                "1' UNION ALL SELECT user(),database()-- -", "1' AND SLEEP(5)-- -",
                "1' AND (SELECT 1 FROM information_schema.tables)-- -", "1 OR 1=1", "1' ORDER BY 3-- -"]
    for i in range(48):
        p = payloads[i % len(payloads)]
        await send(web(ip, "GET", f"/dvwa/vulnerabilities/sqli/?id={quote(p)}&Submit=Submit", 200, ua))
        await asyncio.sleep(random.uniform(0.3, 0.7))


async def xss(send: Send, ip: str) -> None:
    payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
                "javascript:alert(document.cookie)", "<iframe src=javascript:alert(1)>"]
    for i in range(15):
        p = payloads[i % len(payloads)]
        await send(web(ip, "GET", f"/dvwa/vulnerabilities/xss_r/?name={quote(p)}", 200, "curl/8.5.0"))
        await asyncio.sleep(random.uniform(0.5, 1.5))


async def lfi(send: Send, ip: str) -> None:
    payloads = ["../../../../etc/passwd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "....//....//etc/passwd",
                "php://filter/convert.base64-encode/resource=index.php", "file:///etc/shadow"]
    for i in range(10):
        p = payloads[i % len(payloads)]
        target = f"/dvwa/vulnerabilities/fi/?page={quote(p, safe='%')}"
        await send(web(ip, "GET", target, 200, "curl/8.5.0"))
        await asyncio.sleep(random.uniform(0.5, 1.5))


async def web_login_bruteforce(send: Send, ip: str) -> None:
    ua = "Mozilla/5.0 (Hydra)"
    for _ in range(90):
        await send(web(ip, "POST", "/dvwa/login.php", 302, ua))
        await asyncio.sleep(0.4)


async def dos(send: Send, ip: str) -> None:
    ua = "ApacheBench/2.3"
    loop = asyncio.get_running_loop()
    end = loop.time() + 30
    while loop.time() < end:
        late = end - loop.time() < 12
        for _ in range(15):
            status = 503 if late and random.random() < 0.3 else 200
            await send(web(ip, "GET", "/", status, ua, rt=random.uniform(0.2, 2.5) if late else None))
        await asyncio.sleep(0.1)


async def forgot_password(send: Send, ip: str | None = None) -> None:
    """Jebakan: pengguna dikenal salah password 5 kali, lalu berhasil."""
    user, uip = random.choice(USERS)
    ip = ip or uip
    for _ in range(5):
        await send(ssh(f"Failed password for {user} from {ip} port {port()} ssh2"))
        await asyncio.sleep(random.uniform(2, 4))
    await login_ok(send, user, ip)


async def union_search(send: Send, ip: str | None = None) -> None:
    """Jebakan: pengguna biasa mencari artikel berjudul 'union select tutorial'."""
    user, uip = random.choice(USERS)
    ip = ip or uip
    await send(web(ip, "GET", "/blog", 200))
    await asyncio.sleep(1)
    await send(web(ip, "GET", "/search?q=union+select+tutorial", 200))
    await asyncio.sleep(2)
    await send(web(ip, "GET", "/blog/post-2", 200))


@dataclass(frozen=True)
class Scenario:
    key: str
    name: str
    kind: str  # "serangan" | "jebakan"
    expect: str
    about: str
    run: Callable
    uses_known_ip: bool = False


SCENARIOS: dict[str, Scenario] = {s.key: s for s in [
    Scenario("recon_ssh", "Pemindaian SSH", "serangan", "Recon",
             "Koneksi SSH tanpa login, seperti nmap -sV.", recon_ssh),
    Scenario("recon_web", "Pemindaian web (nikto)", "serangan", "Recon",
             "Ratusan path acak dan path sensitif dengan user-agent Nikto.", recon_web),
    Scenario("bruteforce", "Brute force SSH (hydra)", "serangan", "Brute Force",
             "4–6 percobaan password per detik ke akun root selama 75 detik.", bruteforce),
    Scenario("spraying", "Password spraying SSH", "serangan", "Brute Force",
             "20 username berbeda, sebagian besar tidak valid.", spraying),
    Scenario("compromise", "Brute force lalu berhasil masuk", "serangan", "Compromise",
             "Brute force 40 detik, login berhasil, lalu sudo cat /etc/shadow dan useradd.", compromise),
    Scenario("sqli", "SQL injection (sqlmap)", "serangan", "Web Attack",
             "48 request berisi payload SQLi ke DVWA.", sqli),
    Scenario("xss", "XSS", "serangan", "Web Attack", "15 payload XSS lewat curl.", xss),
    Scenario("lfi", "Path traversal / LFI", "serangan", "Web Attack",
             "10 payload, termasuk encode ganda.", lfi),
    Scenario("web_login", "Brute force login web", "serangan", "Brute Force",
             "90 POST ke halaman login DVWA.", web_login_bruteforce),
    Scenario("dos", "DoS satu sumber (ab)", "serangan", "DoS",
             "Sekitar 150 request per detik selama 30 detik.", dos),
    Scenario("forgot_password", "Pengguna lupa password", "jebakan", "Normal",
             "Pengguna dikenal salah password 5 kali lalu berhasil login.", forgot_password, True),
    Scenario("union_search", "Pencarian 'union select tutorial'", "jebakan", "Normal",
             "Pengguna biasa mencari artikel yang kebetulan mirip payload SQLi.", union_search, True),
]}
