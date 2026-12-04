#!/usr/bin/env python3
"""Contact form handler for www.ltaeng.com.

Caddy proxies POST /contact here on 127.0.0.1. Each submission is mailed to
CONTACT_TO through the Google Workspace SMTP relay, which authenticates this
server by its static IP: there is no password anywhere.
"""

import collections
import html
import logging
import os
import re
import smtplib
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from email.message import EmailMessage
from email.utils import formataddr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = int(os.environ.get("CONTACT_PORT", "8081"))
RELAY_HOST = os.environ.get("CONTACT_RELAY_HOST", "smtp-relay.gmail.com")
RELAY_PORT = int(os.environ.get("CONTACT_RELAY_PORT", "587"))
MAIL_FROM = os.environ.get("CONTACT_FROM", "website@ltaeng.com")
MAIL_TO = os.environ.get("CONTACT_TO", "info@ltaeng.com")
HELO_NAME = os.environ.get("CONTACT_HELO", "www.ltaeng.com")

RATE_LIMIT = 5
RATE_WINDOW_SECONDS = 3600
MAX_BODY_BYTES = 16 * 1024
MAX_NAME = 200
MAX_EMAIL = 254
MAX_MESSAGE = 5000

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

log = logging.getLogger("lta-contact")

_hits = collections.defaultdict(collections.deque)
_hits_lock = threading.Lock()


def rate_limited(client_ip):
    now = time.monotonic()
    with _hits_lock:
        if len(_hits) > 10000:
            for ip in [ip for ip, q in _hits.items() if not q or now - q[-1] > RATE_WINDOW_SECONDS]:
                del _hits[ip]
        q = _hits[client_ip]
        while q and now - q[0] > RATE_WINDOW_SECONDS:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
        return False


class SMTPv4(smtplib.SMTP):
    """The relay authorizes this server by its static IPv4 address; the instance's
    IPv6 address is not registered with Google, so IPv6 connections are refused."""

    def _get_socket(self, host, port, timeout):
        family, socktype, proto, _, address = socket.getaddrinfo(
            host, port, socket.AF_INET, socket.SOCK_STREAM)[0]
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        sock.connect(address)
        return sock


def send_mail(name, email, message, client_ip):
    msg = EmailMessage()
    msg["From"] = formataddr(("ltaeng.com contact form", MAIL_FROM))
    msg["To"] = MAIL_TO
    msg["Reply-To"] = formataddr((name, email))
    msg["Subject"] = "Website contact: " + name
    msg.set_content(
        "Name:    {}\nEmail:   {}\nFrom IP: {}\n\n{}\n".format(name, email, client_ip, message)
    )
    with SMTPv4(RELAY_HOST, RELAY_PORT, local_hostname=HELO_NAME, timeout=20) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo(HELO_NAME)
        smtp.send_message(msg)


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{title} — LTA Engineering</title>
<style>
body {{ font-family: ui-sans-serif, system-ui, sans-serif; max-width: 36rem; margin: 15vh auto; padding: 0 1.5rem; line-height: 1.6; }}
a {{ color: #e8a33d; }}
</style></head>
<body><h1>{title}</h1><p>{body}</p><p><a href="/">Back to ltaeng.com</a></p></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "lta-contact"
    sys_version = ""

    def log_message(self, fmt, *args):
        log.info("%s %s", self.client_ip(), fmt % args)

    def client_ip(self):
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[-1].strip()
        return self.client_address[0]

    def page(self, status, title, body):
        data = PAGE.format(title=html.escape(title), body=html.escape(body)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.redirect("/#contact")

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/contact":
            self.page(404, "Not found", "There is nothing here.")
            return

        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            self.page(413, "Message too long", "Please shorten your message and try again.")
            return

        fields = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

        def field(key, limit):
            return (fields.get(key) or [""])[0].strip()[:limit]

        if field("website", 200):
            log.info("%s honeypot filled; dropped", self.client_ip())
            self.redirect("/thanks.html")
            return

        name = CONTROL_CHARS_RE.sub(" ", field("name", MAX_NAME))
        email = field("email", MAX_EMAIL)
        message = field("message", MAX_MESSAGE)

        if not name or not message or not EMAIL_RE.match(email) or CONTROL_CHARS_RE.search(email):
            self.page(400, "Something's missing",
                      "Please give your name, a valid email address and a message.")
            return

        ip = self.client_ip()
        if rate_limited(ip):
            log.warning("%s rate limited", ip)
            self.page(429, "Slow down",
                      "Too many messages from your address. Please try again later.")
            return

        try:
            send_mail(name, email, message, ip)
        except Exception:
            log.exception("%s send failed; submission from %s <%s>:\n%s", ip, name, email, message)
            self.page(502, "Message not sent",
                      "Something went wrong on our side. Please try again later.")
            return

        log.info("%s sent message from %s", ip, email)
        self.redirect("/thanks.html")


def main():
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(message)s")
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    log.info("listening on %s:%d, relaying to %s via %s:%d",
             LISTEN_HOST, LISTEN_PORT, MAIL_TO, RELAY_HOST, RELAY_PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
