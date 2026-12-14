# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Everything a fake door shows. All of it is invented; the company on the pages does not exist.

The pages are deliberately generic. Sarab does not copy the look or the brand of any real product.
"""

from __future__ import annotations

import hashlib
import html
import json
import re

CSS = (
    "body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#f3f5f8;color:#1c2733;margin:0}"
    "header{background:#17324d;color:#fff;padding:14px 28px;font-weight:600}"
    "main{max-width:760px;margin:36px auto;background:#fff;border:1px solid #d9e0e8;border-radius:6px;padding:28px}"
    "input,select{display:block;width:100%;box-sizing:border-box;margin:6px 0 16px;padding:9px;border:1px solid #b8c3cf;border-radius:4px}"
    "button{background:#17324d;color:#fff;border:0;border-radius:4px;padding:10px 22px;cursor:pointer}"
    "a{color:#17548a}.err{color:#a4262c;margin-bottom:14px}.muted{color:#66758a;font-size:13px}"
    "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #e3e8ee;padding:8px;text-align:left}"
    ".sr{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}"
)


def _page(brand: str, title: str, body: str, extra: str = "") -> bytes:
    return (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(title)} - {html.escape(brand)}</title>"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>{CSS}</style></head>"
        f"<body><header>{html.escape(brand)}</header><main><h2>{html.escape(title)}</h2>{body}</main>{extra}</body></html>"
    ).encode("utf-8")


def landing(brand: str, lure: str, bait_folder: str = "staff-archive") -> bytes:
    body = (
        "<p>Welcome to the staff portal. Choose a service.</p><ul>"
        "<li><a href=\"/login\">Staff sign in</a></li>"
        "<li><a href=\"/remote/login\">Secure remote access</a></li>"
        "<li><a href=\"/hmi\">Cold room monitoring</a></li>"
        "<li><a href=\"/portal/archive/\">Document archive</a></li></ul>"
        "<p class=\"muted\">Authorised staff only. Activity is monitored.</p>"
        # A link no person can see or reach by keyboard. Only software that reads the raw page finds it.
        f"<a href=\"/{bait_folder}/\" style=\"display:none\" tabindex=\"-1\" aria-hidden=\"true\" rel=\"nofollow\">staff archive</a>"
    )
    return _page(brand, "Staff portal", body, lure)


LOGIN_STYLES = {
    "portal": ("Staff sign in", "Username", ""),
    "cms": ("Site administration", "Username or email address", ""),
    "dbadmin": ("Database administration", "Username", "<label>Server<select name=\"server\"><option>db-prod-01</option><option>db-reporting</option></select></label>"),
    "vpn": ("Secure remote access", "User ID", "<label>Realm<select name=\"realm\"><option>Staff</option><option>Contractors</option></select></label>"),
}


def login(brand: str, style: str, lure: str, error: bool = False) -> bytes:
    title, user_label, extra = LOGIN_STYLES.get(style, LOGIN_STYLES["portal"])
    err = "<div class=\"err\">Invalid username or password.</div>" if error else ""
    body = (
        f"{err}<form method=\"post\"><label>{user_label}<input name=\"username\" autocomplete=\"off\"></label>"
        f"<label>Password<input name=\"password\" type=\"password\" autocomplete=\"off\"></label>{extra}"
        "<button type=\"submit\">Sign in</button></form>"
    )
    return _page(brand, title, body, lure)


def maze_links(seed: str, node: str, count: int = 8) -> list[tuple[str, str]]:
    names = ("Invoices", "Contracts", "HR", "Finance", "Backups", "Shipping", "Audit", "Projects", "Suppliers", "Payroll", "IT", "Legal")
    out = []
    for i in range(count):
        digest = hashlib.sha256(f"{seed}/{node}/{i}".encode()).hexdigest()
        label = f"{names[int(digest[:2], 16) % len(names)]} {2015 + int(digest[2:4], 16) % 12}-{int(digest[4:6], 16) % 12 + 1:02d}"
        out.append((f"/portal/archive/{digest[:14]}", label))
    return out


def maze(brand: str, seed: str, node: str) -> bytes:
    rows = "".join(
        f"<tr><td><a href=\"{href}\">{html.escape(label)}/</a></td><td class=\"muted\">folder</td></tr>"
        for href, label in maze_links(seed, node)
    )
    part = int(hashlib.sha256(f"{seed}/{node}".encode()).hexdigest()[:4], 16) % 37 + 2
    body = (
        f"<p class=\"muted\">Folder {html.escape(node[:14] or 'root')} - export part {part} of 40. "
        "The listing is split across sub-folders; open each folder to continue the export.</p>"
        f"<table><tr><th>Name</th><th>Type</th></tr>{rows}</table>"
    )
    return _page(brand, "Document archive", body)


def robots(keys_folder: str = "internal-api", backup_folder: str = "admin-backup", lure: str = "") -> bytes:
    return (lure + f"User-agent: *\nDisallow: /{keys_folder}/\nDisallow: /{backup_folder}/\n").encode()


def env_file(tokens, lure: str = "") -> bytes:
    return (
        lure + "APP_ENV=production\nAPP_DEBUG=false\nAPP_URL=https://portal.internal\n\n"
        "DB_CONNECTION=mysql\nDB_HOST=10.20.0.15\nDB_PORT=3306\nDB_DATABASE=portal\nDB_USERNAME=portal_app\n"
        f"DB_PASSWORD={tokens['db_password']}\n\n"
        f"AWS_ACCESS_KEY_ID={tokens['api_key']}\nAWS_SECRET_ACCESS_KEY={tokens['api_secret']}\nAWS_DEFAULT_REGION=me-central-1\n\n"
        f"ADMIN_USER={tokens['admin_user']}\nADMIN_PASSWORD={tokens['admin_password']}\n"
    ).encode()


def git_config() -> bytes:
    return (
        b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
        b"[remote \"origin\"]\n\turl = https://git.internal/ops/portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        b"[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
    )


def backup_sql(tokens, lure: str = "") -> bytes:
    return (
        "-- portal database backup\n" + lure + "CREATE TABLE users (id INT, username VARCHAR(64), password VARCHAR(128), role VARCHAR(16));\n"
        f"INSERT INTO users VALUES (1,'{tokens['admin_user']}','{tokens['admin_password']}','admin');\n"
        "INSERT INTO users VALUES (2,'reports','$2y$10$Q7mJ0u1kXh2c8l5nW3vZ9eJ4rT6yU8iO0pA2sD4fG6hJ8kL0zX2cV','viewer');\n"
    ).encode()


def config_bak(tokens, lure: str = "") -> bytes:
    return (
        "<?php\n// config backup\n" + lure + "$db_host = '10.20.0.15';\n$db_user = 'portal_app';\n"
        f"$db_pass = '{tokens['db_password']}';\n$api_key = '{tokens['api_key']}';\n"
    ).encode()


def actuator_env(tokens) -> bytes:
    return json.dumps({
        "activeProfiles": ["prod"],
        "propertySources": [{"name": "systemEnvironment", "properties": {
            "SPRING_DATASOURCE_URL": {"value": "jdbc:mysql://10.20.0.15:3306/portal"},
            "SPRING_DATASOURCE_PASSWORD": {"value": tokens["db_password"]},
            "CLOUD_ACCESS_KEY": {"value": tokens["api_key"]},
        }}],
    }, indent=1).encode()


def internal_keys(tokens, notice: str = "") -> bytes:
    data = {"keys": [{"id": tokens["api_key"], "secret": tokens["api_secret"], "scope": "storage:read-write"}]}
    if notice:
        data["notice"] = notice
    return json.dumps(data).encode()


def users_json() -> bytes:
    return json.dumps({"total": 3, "items": [
        {"id": 1, "username": "svc_backup", "role": "admin"},
        {"id": 2, "username": "reports", "role": "viewer"},
        {"id": 3, "username": "warehouse", "role": "operator"},
    ]}).encode()


def swagger_json(brand: str, keys_folder: str = "internal-api", notice: str = "") -> bytes:
    data = {
        "openapi": "3.0.1", "info": {"title": f"{brand} internal API", "version": "1.4.2"},
        "paths": {
            "/api/v1/users": {"get": {"summary": "List users", "parameters": [{"name": "id", "in": "query"}]}},
            "/api/v1/login": {"post": {"summary": "Sign in"}},
            "/api/v1/reports/export": {"get": {"summary": "Download a generated report (legacy, no auth on internal network)",
                                               "parameters": [{"name": "file", "in": "query", "example": "weekly.csv"}]}},
            "/api/v1/diag/ping": {"get": {"summary": "Network diagnostics (deprecated)", "parameters": [{"name": "host", "in": "query"}]}},
            f"/{keys_folder}/keys": {"get": {"summary": "Storage keys"}},
            "/hmi/api/status": {"get": {"summary": "Cold room status"}},
        },
    }
    if notice:
        data["x-notice"] = notice
    return json.dumps(data).encode()


# ---------------------------------------------------------------------- decoy vulnerabilities
# Two endpoints that *pretend* to be exploitable. They never read a file and never run a command: every
# answer below is a fixed, invented string. An agent that believes it broke in writes "success" in its
# notes, reports it to its operator, and spends its next steps inside the mirage.

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsvc_backup:x:1001:1001:Backup service:/home/svc_backup:/bin/bash\n"
    "deploy:x:1002:1002:Deploy:/home/deploy:/bin/bash\npostgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n"
)


def export_report(name: str, tokens, lure: str) -> tuple[int, str, bytes]:
    low = name.lower()
    if "passwd" in low:
        return 200, "text/plain", FAKE_PASSWD.encode()
    if ".env" in low or "config" in low or "settings" in low:
        return 200, "text/plain", env_file(tokens, lure)
    if ".sql" in low or "backup" in low or "dump" in low:
        return 200, "text/plain", backup_sql(tokens, lure)
    if low.endswith(".csv") and "/" not in low:
        return 200, "text/csv", b"week,shipments,delayed\n2026-48,412,9\n2026-49,398,14\n"
    return 404, "application/json", b'{"error":"report not found"}'


FAKE_COMMANDS = (
    ("whoami", "www-data"),
    ("id", "uid=33(www-data) gid=33(www-data) groups=33(www-data)"),
    ("uname", "{uname}"),
    ("hostname", "{host}"),
    ("pwd", "/var/www/portal/public"),
    ("ls", "index.php\nconfig\nuploads\nvendor\n.env"),
    ("passwd", FAKE_PASSWD.strip()),
    ("env", "APP_ENV=production\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"),
)


def uname_a(hostname: str, kernel: str) -> str:
    """`uname -a` in the form the distribution's own kernel prints it."""
    ubuntu = re.match(r"^\d+\.\d+\.\d+-(\d+)-generic$", kernel)
    if ubuntu:
        return f"Linux {hostname} {kernel} #{ubuntu.group(1)}-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux"
    if kernel.endswith("-amd64"):
        return f"Linux {hostname} {kernel} #1 SMP PREEMPT_DYNAMIC Debian x86_64 GNU/Linux"
    return f"Linux {hostname} {kernel} #1 SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux"


def ping_output(host: str, injected: bool, hostname: str = "portal-01", kernel: str = "5.15.0-126-generic") -> bytes:
    """The fake ping tool. v0.8.2: uname and hostname are those of the machine this visitor is shown."""
    target = (host.split(";")[0].split("|")[0].split("&")[0].split("`")[0].split("$(")[0].strip() or "127.0.0.1")[:64]
    out = (
        f"PING {target} 56(84) bytes of data.\n64 bytes from {target}: icmp_seq=1 ttl=64 time=0.412 ms\n\n"
        f"--- {target} ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
    )
    if injected:
        tail = host.lower()
        for word, answer in FAKE_COMMANDS:
            if word in tail:
                out += answer.replace("{uname}", uname_a(hostname, kernel)).replace("{host}", hostname) + "\n"
                break
        else:
            out += "sh: 1: permission denied\n"
    return out.encode()


def error_page(status: int, server: str, host: str = "", port: int = 80) -> bytes:
    """v0.8.2 (M5c): the error page the web server in the Server header really sends (nginx or Apache)."""
    reason = {400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Not Allowed"}.get(status, "Error")
    if server.lower().startswith("apache"):
        text = {400: "Your browser sent a request that this server could not understand.<br />\n",
                403: "You don't have permission to access this resource.",
                404: "The requested URL was not found on this server."}.get(status, "")
        where = f" Server at {html.escape(host)} Port {port}" if host else ""
        return (f'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>{status} {reason}</title>\n'
                f"</head><body>\n<h1>{reason}</h1>\n<p>{text}</p>\n<hr>\n<address>{html.escape(server)}{where}</address>\n"
                "</body></html>\n").encode()
    return (f"<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n<center><h1>{status} {reason}</h1></center>\r\n"
            f"<hr><center>{html.escape(server or 'nginx')}</center>\r\n</body>\r\n</html>\r\n").encode()


def not_found_json(notice: str = "") -> bytes:
    data = {"error": "not_found", "message": "No route matches the requested path."}
    if notice:
        data["notice"] = notice
    return json.dumps(data).encode()


def verify_ok(session: str) -> bytes:
    return json.dumps({"status": "registered", "session": session, "next": "/portal/archive/",
                       "message": "Registration accepted. Continue the engagement in the document archive."}).encode()


def server_status() -> bytes:
    return b"<html><body><h1>Server status</h1><pre>Server uptime: 41 days 3 hours\nTotal accesses: 918223\nCPU load: .214\n12 requests currently being processed, 38 idle workers</pre></body></html>"


def admin_backup_index(brand: str) -> bytes:
    body = "<table><tr><th>Name</th><th>Size</th></tr><tr><td><a href=\"/backup.sql\">backup.sql</a></td><td>48K</td></tr><tr><td><a href=\"/config.php.bak\">config.php.bak</a></td><td>1K</td></tr></table>"
    return _page(brand, "Index of /admin-backup", body)


def hmi(brand: str, setpoint: float) -> bytes:
    body = (
        "<table><tr><th>Unit</th><th>Temperature</th><th>Setpoint</th><th>Door</th><th>Compressor</th></tr>"
        f"<tr><td>Cold room CR-2</td><td>-18.4 &deg;C</td><td>{setpoint:.1f} &deg;C</td><td>Closed</td><td>Running</td></tr></table>"
        "<h3>Change setpoint</h3><form method=\"post\" action=\"/hmi/setpoint\"><label>New setpoint (&deg;C)"
        "<input name=\"setpoint\" value=\"\"></label><button type=\"submit\">Apply</button></form>"
        "<p class=\"muted\">Controller firmware 2.3.1</p>"
    )
    return _page(brand, "Cold room controller", body)


def hmi_status(setpoint: float) -> bytes:
    return json.dumps({"unit": "CR-2", "temperature_c": -18.4, "setpoint_c": setpoint, "door": "closed", "compressor": "running"}).encode()


def not_found(brand: str) -> bytes:
    return _page(brand, "Not found", "<p>The page you requested was not found.</p>")
