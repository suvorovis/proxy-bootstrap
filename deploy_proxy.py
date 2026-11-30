#!/usr/bin/env python3
import argparse
import base64
import copy
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

VERSION = 'v3.6.0'
ARCHIVE_HASHES = {
    'amd64': '3c6b72f216ca6acc6c0b99b1f90b629579a483824b6cf744b23aeba28ebf3bd3',
    'arm64': '3c244f547e394f6af3a9daae56ae796ab0b53ffe022770a4ab2395b98ada6247',
}
STATE_DIR = pathlib.Path('/var/lib/proxy-bootstrap')
INSTALLED_SCRIPT = '/usr/local/libexec/proxy-bootstrap.py'
XUI_DIR = pathlib.Path('/usr/local/x-ui')
CLI_PATH = pathlib.Path('/usr/bin/x-ui')
DB_PATH = pathlib.Path('/etc/x-ui/x-ui.db')
SITE_DIR = pathlib.Path('/var/www/site')
CDN_SITE_DIR = pathlib.Path('/var/www/site-cdn')
NGINX_SITES_AVAILABLE = pathlib.Path('/etc/nginx/sites-available')
NGINX_SITES_ENABLED = pathlib.Path('/etc/nginx/sites-enabled')
DEPLOY_HOOK_PATH = pathlib.Path('/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh')
ROLLBACK = 'proxy-bootstrap-rollback'
UPSTREAM_PROXY_TAG = 'upstream-proxy'
RESERVED_XUI_PORTS = frozenset({11111, 62789})
DOMAIN_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
ALIAS_NAME_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9_-]{0,31}$')
SITE_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" aria-hidden="true">'
    '<rect width="64" height="64" rx="14" fill="#11161d"/>'
    '<path d="M10 34 C16 34, 18 18, 24 18 C30 18, 30 46, 36 46 C42 46, 44 24, 50 24 C53 24, 54 32, 56 32" '
    'fill="none" stroke="#4fd1a5" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
CDN_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">'
    '<rect width="64" height="64" rx="12" fill="#f4f1ea" stroke="#1f3a52" stroke-width="3"/>'
    '<line x1="10" y1="34" x2="54" y2="34" stroke="#9aa7b2" stroke-width="1.5"/>'
    '<line x1="16" y1="34" x2="16" y2="20" stroke="#1f3a52" stroke-width="2.5"/>'
    '<circle cx="16" cy="20" r="3" fill="#c05621"/>'
    '<line x1="26" y1="34" x2="26" y2="14" stroke="#1f3a52" stroke-width="2.5"/>'
    '<circle cx="26" cy="14" r="3" fill="#c05621"/>'
    '<line x1="36" y1="34" x2="36" y2="48" stroke="#1f3a52" stroke-width="2.5"/>'
    '<circle cx="36" cy="48" r="3" fill="#c05621"/>'
    '<line x1="46" y1="34" x2="46" y2="24" stroke="#1f3a52" stroke-width="2.5"/>'
    '<circle cx="46" cy="24" r="3" fill="#c05621"/></svg>'
)


def is_valid_domain(value):
    return len(value) <= 253 and bool(DOMAIN_RE.fullmatch(value))


def is_valid_public_host(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return is_valid_domain(value.lower().rstrip('.'))


def parse_args(argv):
    p = argparse.ArgumentParser(
        description='Deploy 3x-ui VLESS/XHTTP/REALITY self-steal with nginx and Let\'s Encrypt to a fresh Ubuntu/Debian VM.'
    )
    p.add_argument('target', help='SSH alias or initial user@host (usually root@IP)')
    p.add_argument('--domain', required=True,
                   help='DNS domain pointing directly to the VM IP (A record, DNS-only, no CDN proxy)')
    p.add_argument('--cdn-domain',
                   help='Optional second domain for CDN-proxied VLESS/XHTTP/TLS fallback (e.g. Gcore, BunnyCDN, Fastly, CloudFront, Cloudflare)')
    p.add_argument('--cdn-address',
                   help='Optional CDN edge IP/host for the 3x-ui Hosts entry (defaults to --cdn-domain)')
    p.add_argument('--email', help='Email for Let\'s Encrypt certificate registration (optional)')
    p.add_argument('--port', type=int, help='Initial SSH port; otherwise use SSH config')
    p.add_argument('--identity', default='~/.ssh/id_rsa')
    p.add_argument('--public-key', default='~/.ssh/id_rsa.pub')
    p.add_argument('--user', default='deploy', help='New sudo user')
    p.add_argument('--ssh-port', type=int, default=2222)
    p.add_argument('--ui-port', type=int, default=2053,
                   help='3x-ui loopback port proxied behind nginx on 443 (default: 2053)')
    p.add_argument('--sub-port', type=int, default=2096,
                   help='3x-ui subscription loopback port proxied behind nginx on 443 (default: 2096)')
    p.add_argument('--nginx-port', type=int, default=8443,
                   help='Local nginx HTTPS self-steal loopback port behind Xray 443 (default: 8443)')
    p.add_argument('--cdn-port', type=int, default=10086,
                   help='Local loopback port for optional CDN XHTTP inbound behind nginx (default: 10086)')
    p.add_argument('--name', help='Prefix for local recovery credentials file; defaults to a short SSH alias or proxy')
    p.add_argument('--public-host', help='Public IP/domain for VLESS client links; defaults to --domain')
    p.add_argument('--skip-upgrade', action='store_true', help='Skip apt upgrade (apt update still runs)')
    a = p.parse_args(argv)
    if not re.fullmatch(r'(?:[a-zA-Z0-9_.-]+@)?[a-zA-Z0-9][a-zA-Z0-9_.-]*', a.target):
        p.error('target must be an SSH alias, IPv4 or hostname, optionally prefixed by user@')
    def normalize_domain(value, label):
        normalized = value.strip().lower().rstrip('.')
        if not is_valid_domain(normalized):
            p.error(f'{label} must be a valid DNS hostname (<= 253 chars, not an IP address)')
        return normalized

    a.domain = normalize_domain(a.domain, 'domain')
    if a.cdn_domain is not None:
        a.cdn_domain = normalize_domain(a.cdn_domain, 'cdn-domain')
        if a.cdn_domain == a.domain:
            p.error('cdn-domain must differ from domain (main domain must stay DNS-only for REALITY)')
    if a.cdn_address is not None:
        if a.cdn_domain is None:
            p.error('cdn-address requires --cdn-domain')
        a.cdn_address = a.cdn_address.strip().lower().rstrip('.')
        if not is_valid_public_host(a.cdn_address):
            p.error('invalid IP or hostname for cdn-address')
    if a.email is not None:
        a.email = a.email.strip()
        if not EMAIL_RE.fullmatch(a.email):
            p.error('invalid email address')
    ports = [a.ssh_port, a.ui_port, a.sub_port, a.nginx_port]
    if a.cdn_domain is not None:
        ports.append(a.cdn_port)
    all_checked_ports = ports if a.cdn_domain is not None else ports + [a.cdn_port]
    if (len(set(ports)) != len(ports) or any(x < 1024 or x > 65535 for x in all_checked_ports) or
            any(x in RESERVED_XUI_PORTS for x in all_checked_ports)):
        p.error('SSH/UI/subscription/nginx/cdn ports must be distinct, in 1024..65535, and not 11111/62789')
    if a.port is not None and not 1 <= a.port <= 65535:
        p.error('initial SSH port must be in 1..65535')
    if a.user == 'root' or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}', a.user):
        p.error('invalid non-root username')
    if a.name is None:
        host = a.target.split('@')[-1]
        a.name = host if ALIAS_NAME_RE.fullmatch(host) else 'proxy'
    if not ALIAS_NAME_RE.fullmatch(a.name):
        p.error('alias name must start with a letter and contain at most 32 letters, digits, underscores or hyphens')
    if a.public_host and not is_valid_public_host(a.public_host):
        p.error('invalid IP or hostname for public_host')
    return a


def poll_until(check, attempts, delay, error_message):
    last_error = None
    for attempt in range(attempts):
        try:
            result = check()
            if result is not None:
                return result
        except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            last_error = exc
        if attempt + 1 < attempts:
            time.sleep(delay)
    if last_error is not None:
        raise RuntimeError(error_message) from last_error
    raise RuntimeError(error_message)


def ipv6_enabled():
    return pathlib.Path('/proc/net/if_inet6').exists()


def firewall_rules(ssh_ports):
    ports = ', '.join(str(x) for x in sorted(set([80, 443] + list(ssh_ports))))
    return '''table inet proxy_bootstrap {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ct state invalid drop
    ip protocol icmp accept
    meta l4proto 58 accept # ipv6-icmp, also works without /etc/protocols
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    tcp dport { %s } accept
  }
}
''' % ports


def firewall_service_unit():
    return '''[Unit]
Description=Proxy VM firewall
DefaultDependencies=no
Conflicts=shutdown.target
Before=network-pre.target shutdown.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/proxy-bootstrap.nft
[Install]
WantedBy=sysinit.target
'''


def xui_service_unit():
    return '''[Unit]
Description=3x-ui proxy panel
After=network-online.target nginx.service
Wants=network-online.target nginx.service
[Service]
Type=simple
WorkingDirectory=/usr/local/x-ui
ExecStart=/usr/local/x-ui/x-ui
ExecReload=/bin/kill -USR1 $MAINPID
Restart=on-failure
RestartSec=5
UMask=0077
[Install]
WantedBy=multi-user.target
'''


def final_ssh_config(port):
    return '''# Managed by proxy-bootstrap; original retained for rollback.
Port %s
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
UsePAM yes
X11Forwarding no
AllowTcpForwarding local
GatewayPorts no
PermitEmptyPasswords no
Subsystem sftp internal-sftp
''' % port


def nginx_server_names(state):
    if state.get('cdn_domain'):
        return f"{state['domain']} {state['cdn_domain']}"
    return state['domain']


def nginx_http_config(state):
    ipv6_listen = '    listen [::]:80;\n' if state.get('ipv6', True) else ''
    return f'''server {{
    listen 80;
{ipv6_listen}    server_name {nginx_server_names(state)};
    root {SITE_DIR};

    location /.well-known/acme-challenge/ {{ }}
    location / {{
        return 301 https://$host$request_uri;
    }}
}}
'''


def nginx_site_config(state):
    domain = state['domain']
    cert = state.get('cert_path', f'/etc/letsencrypt/live/{domain}/fullchain.pem')
    key = state.get('key_path', f'/etc/letsencrypt/live/{domain}/privkey.pem')
    cdn_server = ''
    if state.get('cdn_domain'):
        cdn_server = f'''
server {{
    listen 127.0.0.1:{state['nginx_port']} ssl http2;
    server_name {state['cdn_domain']};
    port_in_redirect off;

    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;

    root {CDN_SITE_DIR};
    index index.html;

    location /.well-known/acme-challenge/ {{
        root {SITE_DIR};
    }}

    location / {{
        try_files $uri $uri/ =404;
    }}

    location {state['cdn_xhttp_path']} {{
        proxy_request_buffering off;
        proxy_buffering off;
        client_max_body_size 0;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
        proxy_connect_timeout 10s;
        proxy_pass http://127.0.0.1:{state['cdn_port']};
    }}
}}
'''
    return f'''map $http_upgrade $connection_upgrade {{
    default upgrade;
    '' close;
}}

{nginx_http_config(state)}
server {{
    listen 127.0.0.1:{state['nginx_port']} ssl http2;
    server_name {domain};
    port_in_redirect off;

    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;

    root {SITE_DIR};
    index index.html;

    location / {{
        try_files $uri $uri/ =404;
    }}

    location {state['panel_path']} {{
        proxy_pass http://127.0.0.1:{state['ui_port']}{state['panel_path']};
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_redirect off;
    }}

    location {state['sub_path']} {{
        proxy_pass http://127.0.0.1:{state['sub_port']}{state['sub_path']};
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_redirect off;
    }}

    location {state['sub_json_path']} {{
        proxy_pass http://127.0.0.1:{state['sub_port']}{state['sub_json_path']};
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_redirect off;
    }}
}}
{cdn_server}'''


def certbot_command(domain, email, cdn_domain=None):
    cmd = ['certbot', 'certonly', '--webroot', '-w', str(SITE_DIR), '-d', domain]
    if cdn_domain:
        cmd += ['-d', cdn_domain]
    cmd += ['--non-interactive', '--agree-tos']
    if email:
        return cmd + ['--email', email]
    return cmd + ['--register-unsafely-without-email']


SNIFFING_CONFIG = {'enabled': True, 'destOverride': ['http', 'tls', 'quic'], 'routeOnly': True}


def make_xhttp_settings(path, mode, host='', max_request_times=None):
    xmux = {'hKeepAlivePeriod': 10}
    if max_request_times is not None:
        xmux['hMaxRequestTimes'] = max_request_times
    return {
        'path': path,
        'host': host,
        'headers': {},
        'scMaxBufferedPosts': 30,
        'scMaxEachPostBytes': '1000000',
        'scStreamUpServerSecs': '20-80',
        'noSSEHeader': False,
        'xPaddingBytes': '100-1000',
        'mode': mode,
        # 3x-ui 3.6.0 strips xmux from server config.json and emits it into subscriptions.
        'xmux': xmux,
    }


def make_vless_client(client_id, email, sub_id):
    # In 3x-ui 3.6.0 Client.tgId is int64; a string causes JSON unmarshal errors when editing clients.
    return {
        'id': client_id,
        'email': email,
        'enable': True,
        'flow': '',
        'subId': sub_id,
        'tgId': 0,
        'comment': '',
        'limitIp': 0,
        'totalGB': 0,
        'expiryTime': 0,
        'reset': 0,
    }


def make_inbound(state):
    # Omit ML-DSA-65 on Let's Encrypt self-steal: ECDSA chains are ~3441 bytes,
    # shorter than the >3500 bytes ML-DSA-65 needs (which fails with padding: -103).
    stream = {
        'network': 'xhttp',
        'security': 'reality',
        'externalProxy': [],
        'xhttpSettings': make_xhttp_settings(state['xhttp_path'], mode='auto'),
        'realitySettings': {
            'show': False,
            'xver': 0,
            # Always point to local nginx, never domain:443 (which loops back into Xray and OOM-kills it).
            'target': f"127.0.0.1:{state['nginx_port']}",
            'serverNames': [state['domain']],
            'privateKey': state['reality_private_key'],
            'shortIds': [state['short_id']],
            'settings': {
                'publicKey': state['reality_public_key'],
                'fingerprint': 'chrome',
                'serverName': state['domain'],
                'spiderX': state['spider_x'],
            },
        },
    }
    return {
        'remark': 'VLESS XHTTP REALITY',
        'enable': True,
        'listen': state['listen_ip'],
        'port': 443,
        'protocol': 'vless',
        'expiryTime': 0,
        'settings': json.dumps({
            'clients': [make_vless_client(state['client_id'], 'primary', state['sub_id'])],
            'decryption': state['vless_decryption'],
            'encryption': state['vless_encryption'],
        }),
        'streamSettings': json.dumps(stream),
        'sniffing': json.dumps(SNIFFING_CONFIG),
        'shareAddrStrategy': 'custom',
        'shareAddr': state['public_host'],
    }


def make_cdn_inbound(state):
    cdn_domain = state['cdn_domain']
    stream = {
        'network': 'xhttp',
        'security': 'none',
        'externalProxy': [],
        # Rotate CDN H2 connections before edge keepalive_requests limits (e.g. nginx 1000)
        # trigger an abrupt GOAWAY on in-flight packet-up requests.
        'xhttpSettings': make_xhttp_settings(
            state['cdn_xhttp_path'],
            mode='packet-up',
            host=cdn_domain,
            max_request_times='600-900',
        ),
    }
    return {
        'remark': 'VLESS XHTTP CDN',
        'enable': True,
        'listen': '127.0.0.1',
        'port': state['cdn_port'],
        'protocol': 'vless',
        'expiryTime': 0,
        'settings': json.dumps({
            'clients': [],
            'decryption': state.get('cdn_vless_decryption', 'none'),
            'encryption': state.get('cdn_vless_encryption', 'none'),
        }),
        'streamSettings': json.dumps(stream),
        'sniffing': json.dumps(SNIFFING_CONFIG),
    }


def cdn_endpoint(data):
    return data.get('cdn_address') or data.get('cdn_domain')


def format_host_port(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def make_cdn_host(state, inbound_id):
    cdn_domain = state['cdn_domain']
    return {
        'inboundIds': [inbound_id],
        'hosts': [cdn_endpoint(state)],
        'remark': 'VLESS XHTTP CDN',
        'port': 443,
        'security': 'tls',
        'sni': cdn_domain,
        'hostHeader': cdn_domain,
        'fingerprint': 'chrome',
        'alpn': ['h2', 'http/1.1'],
    }


def panel_settings(state):
    domain = state['domain']
    return {
        'webListen': '127.0.0.1',
        'webPort': str(state['ui_port']),
        'webBasePath': state['panel_path'],
        'webCertFile': '',
        'webKeyFile': '',
        'subEnable': 'true',
        'subListen': '127.0.0.1',
        'subPort': str(state['sub_port']),
        'subDomain': domain,
        'subPath': state['sub_path'],
        'subCertFile': '',
        'subKeyFile': '',
        'subJsonEnable': 'true',
        'subJsonPath': state['sub_json_path'],
        'subURI': f"https://{domain}{state['sub_path']}",
        'subJsonURI': f"https://{domain}{state['sub_json_path']}",
    }


def run(command, capture=False, data=None, env=None, check=True, terminal=False):
    if terminal:
        with open('/dev/tty') as tty:
            return subprocess.run(command, stdin=tty, text=True, check=check, env=env)
    return subprocess.run(command, input=data, text=True, check=check,
                          stdout=subprocess.PIPE if capture else None, env=env)


def write_file(path, content, mode=0o600):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(content)
    temporary.chmod(mode)
    temporary.replace(path)


def save_state(state):
    write_file(STATE_DIR / 'state.json', json.dumps(state, indent=2) + '\n')


def load_state():
    return json.loads((STATE_DIR / 'state.json').read_text())


def verify_digest(content, expected):
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError('3x-ui archive SHA-256 mismatch')


def validate_archive(members):
    for member in members:
        path = pathlib.PurePosixPath(member.name)
        if path.is_absolute() or '..' in path.parts or not (member.isfile() or member.isdir()):
            raise ValueError('Unsafe member in 3x-ui archive')


def install_archive():
    arch = run(['dpkg', '--print-architecture'], capture=True).stdout.strip()
    if arch not in ARCHIVE_HASHES:
        raise RuntimeError('Only amd64 and arm64 are supported')
    archive = STATE_DIR / 'x-ui.tar.gz'
    url = f'https://github.com/MHSanaei/3x-ui/releases/download/{VERSION}/x-ui-linux-{arch}.tar.gz'
    run(['curl', '--fail', '--location', '--proto', '=https', '--tlsv1.2',
         '--retry', '3', '--max-time', '300', '--output', str(archive), url])
    verify_digest(archive.read_bytes(), ARCHIVE_HASHES[arch])
    unpack = STATE_DIR / 'unpack'
    unpack.mkdir(mode=0o700)
    with tarfile.open(archive) as bundle:
        members = bundle.getmembers()
        validate_archive(members)
        bundle.extractall(unpack, members=members)
    shutil.copytree(unpack / 'x-ui', XUI_DIR)
    (XUI_DIR / 'x-ui').chmod(0o755)
    install_cli_menu()
    xray = XUI_DIR / 'bin' / ('xray-linux-' + arch)
    xray.chmod(0o755)
    archive.unlink()
    shutil.rmtree(unpack)
    return str(xray)


def install_cli_menu():
    if CLI_PATH.exists():
        return
    write_file(CLI_PATH, (XUI_DIR / 'x-ui.sh').read_text(), 0o755)


def write_static_tree(root_dir, files):
    root_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    root_dir.chmod(0o755)
    for rel_path, content in files.items():
        destination = root_dir / rel_path
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_file(destination, content, 0o644)


def deploy_static_site(state):
    write_static_tree(SITE_DIR, static_site_files(state['domain']))
    if state.get('cdn_domain'):
        write_static_tree(CDN_SITE_DIR, cdn_static_site_files(state['cdn_domain']))


def configure_web_stack(state):
    deploy_static_site(state)
    default_site = NGINX_SITES_ENABLED / 'default'
    if default_site.exists() or default_site.is_symlink():
        default_site.unlink()
    available = NGINX_SITES_AVAILABLE / state['domain']
    enabled = NGINX_SITES_ENABLED / state['domain']
    write_file(available, nginx_http_config(state), 0o644)
    if enabled.is_symlink() or enabled.exists():
        enabled.unlink()
    enabled.symlink_to(available)
    run(['nginx', '-t'])
    run(['systemctl', 'enable', '--now', 'nginx'])
    run(['systemctl', 'reload', 'nginx'])
    run(certbot_command(state['domain'], state.get('email'), state.get('cdn_domain')))
    write_file(DEPLOY_HOOK_PATH, '#!/bin/sh\nsystemctl reload nginx\n', 0o755)
    write_file(available, nginx_site_config(state), 0o644)
    run(['nginx', '-t'])
    run(['systemctl', 'reload', 'nginx'])


class PanelAPI:
    def __init__(self, state):
        self.base = f"http://127.0.0.1:{state['ui_port']}{state['panel_path']}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ''

    def request(self, path, payload=None, form=False):
        data = None
        if payload is not None:
            data = (urllib.parse.urlencode(payload) if form else json.dumps(payload)).encode()
        content_type = 'application/x-www-form-urlencoded' if form else 'application/json'
        headers = {'Content-Type': content_type, 'X-CSRF-Token': self.csrf}
        request = urllib.request.Request(self.base + path, data=data, headers=headers)
        with self.opener.open(request, timeout=20) as response:
            result = json.load(response)
        if not result.get('success'):
            raise RuntimeError('3x-ui API operation failed: ' + path)
        return result.get('obj')

    def login(self, state):
        self.csrf = self.request('csrf-token')
        self.request('login', {'username': state['panel_user'], 'password': state['panel_password']})
        self.csrf = self.request('csrf-token')


def configure_database(state):
    import bcrypt
    DB_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    run([str(XUI_DIR / 'x-ui'), 'setting', '-port', str(state['ui_port']),
         '-listenIP', '127.0.0.1'], capture=True)
    password_hash = bcrypt.hashpw(state['panel_password'].encode(), bcrypt.gensalt()).decode()
    with sqlite3.connect(DB_PATH) as connection:
        if connection.execute('SELECT count(*) FROM users').fetchone()[0] != 1:
            raise RuntimeError('Unexpected initial 3x-ui user schema')
        connection.execute('UPDATE users SET username=?, password=?', (state['panel_user'], password_hash))
        for key, value in panel_settings(state).items():
            connection.execute('DELETE FROM settings WHERE key=?', (key,))
            connection.execute('INSERT INTO settings(key,value) VALUES (?,?)', (key, value))
    DB_PATH.chmod(0o600)


def wait_panel(state):
    api = PanelAPI(state)

    def check():
        api.request('csrf-token')
        return api

    return poll_until(check, attempts=30, delay=1, error_message='3x-ui panel did not become ready')


def fetch_subscription_payload(state):
    url = f"http://127.0.0.1:{state['sub_port']}{state['sub_path']}{state['sub_id']}"
    request = urllib.request.Request(url, headers={'Host': state['domain']})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch():
        with opener.open(request, timeout=10) as response:
            raw = response.read().decode().strip()
        if not raw.startswith('vless://'):
            raw = base64.b64decode(raw + '=' * (-len(raw) % 4)).decode()
        return raw

    return poll_until(fetch, attempts=20, delay=1, error_message='Subscription server did not respond')


def verify_https_endpoints(state, insecure=False):
    domain = state['domain']
    listen_ip = state.get('listen_ip', '127.0.0.1')
    endpoints = [
        (domain, '/', 'decoy site'),
        (domain, state['panel_path'], '3x-ui panel'),
        (domain, state['sub_path'] + state['sub_id'], 'subscription endpoint'),
        (domain, state['sub_json_path'] + state['sub_id'], 'JSON subscription endpoint'),
    ]
    if state.get('cdn_domain'):
        endpoints.append((state['cdn_domain'], '/', 'CDN origin decoy site'))
    for host, path, label in endpoints:
        cmd = ['curl', '--noproxy', '*', '--silent', '--show-error', '--max-time', '10',
               '--resolve', f'{host}:443:{listen_ip}',
               '--output', '/dev/null', '--write-out', '%{http_code}',
               f'https://{host}{path}']
        if insecure:
            cmd.insert(1, '--insecure')

        def check_endpoint():
            status = run(cmd, capture=True).stdout
            if status != '200':
                raise RuntimeError(f'HTTP {status}')
            return True

        poll_until(check_endpoint, attempts=15, delay=1,
                   error_message=f'HTTPS check via port 443 failed for {label} ({host}{path})')


def verify_deployment(state, insecure_tls=False):
    api = wait_panel(state)
    api.login(state)
    inbounds = api.request('panel/api/inbounds/list')
    expected_ports = {443, state['cdn_port']} if state.get('cdn_domain') else {443}
    enabled_ports = {item['port'] for item in inbounds if item.get('enable')}
    if len(inbounds) != len(expected_ports) or enabled_ports != expected_ports:
        raise RuntimeError(f'Expected enabled VLESS inbounds on ports {sorted(expected_ports)}')
    payload = fetch_subscription_payload(state)
    vless_link = validate_subscription(payload, state)
    run([state['xray'], 'run', '-test', '-config', str(XUI_DIR / 'bin/config.json')], capture=True)
    verify_https_endpoints(state, insecure=insecure_tls)
    probe_proxy(state)
    return vless_link


def make_probe_config(state, socks_port):
    reality = {
        'serverName': state['domain'],
        'password': state['reality_public_key'],
        'shortId': state['short_id'],
        'fingerprint': 'chrome',
    }
    server = {
        'address': state.get('listen_ip', '127.0.0.1'),
        'port': 443,
        'users': [{'id': state['client_id'], 'encryption': state.get('vless_encryption', 'none')}],
    }
    outbound = {
        'protocol': 'vless',
        'settings': {'vnext': [server]},
        'streamSettings': {
            'network': 'xhttp',
            'security': 'reality',
            'xhttpSettings': {'path': state['xhttp_path'], 'mode': 'auto'},
            'realitySettings': reality,
        },
    }
    return {
        'log': {'loglevel': 'warning', 'access': 'none'},
        'inbounds': [{'listen': '127.0.0.1', 'port': socks_port, 'protocol': 'socks',
                      'settings': {'auth': 'noauth'}}],
        'outbounds': [outbound],
    }


def wait_for_local_socks(process, socks_port):
    def check():
        if process.poll() is not None:
            raise RuntimeError('Proxy self-test client could not start')
        with socket.create_connection(('127.0.0.1', socks_port), timeout=0.2):
            return True

    poll_until(check, attempts=50, delay=0.1, error_message='Proxy self-test SOCKS listener did not start')


def stop_process(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def probe_proxy(state):
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        socks_port = reservation.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='proxy-selftest-') as directory:
        config_path = pathlib.Path(directory) / 'client.json'
        write_file(config_path, json.dumps(make_probe_config(state, socks_port)))
        with (pathlib.Path(directory) / 'client.log').open('w') as log:
            process = subprocess.Popen([state['xray'], 'run', '-config', str(config_path)], stdout=log, stderr=log)
            try:
                wait_for_local_socks(process, socks_port)
                # --noproxy '' clears env NO_PROXY without disabling --socks5-hostname (unlike '*').
                result = subprocess.run(
                    ['curl', '--noproxy', '', '--socks5-hostname', f'127.0.0.1:{socks_port}',
                     '--fail', '--silent', '--show-error', '--max-time', '25', '--output', '/dev/null',
                     '--write-out', '%{http_code}', 'https://example.com'],
                    text=True, capture_output=True, check=True, timeout=30,
                )
                if result.stdout != '200':
                    raise RuntimeError('Proxy HTTPS self-test did not return HTTP 200')
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError('HTTPS through configured VLESS/XHTTP/REALITY failed') from exc
            finally:
                stop_process(process)
    print('Proxy HTTPS self-test passed.', flush=True)


def matches_vless_link(raw_link, expected_host, expected_user, expected_query):
    link = urllib.parse.urlsplit(raw_link)
    query = urllib.parse.parse_qs(link.query)
    return (link.hostname == expected_host.lower() and link.port == 443 and
            link.username == expected_user and
            all(query.get(k) == [v] for k, v in expected_query.items()))


def require_unique_vless_link(links, expected_host, expected_user, expected_query, error_message):
    matches = [
        item for item in links
        if matches_vless_link(item, expected_host, expected_user, expected_query)
    ]
    if len(matches) != 1:
        raise RuntimeError(error_message)
    return matches[0]


def validate_subscription(payload, state):
    links = [line for line in payload.splitlines() if line.startswith('vless://')]
    expected_count = 2 if state.get('cdn_domain') else 1
    if len(links) != expected_count:
        raise RuntimeError(f'Expected {expected_count} VLESS link(s) in subscription, got {len(links)}')
    reality_expected = {
        'pbk': state['reality_public_key'],
        'sid': state['short_id'],
        'sni': state['domain'],
        'type': 'xhttp',
        'security': 'reality',
        'path': state['xhttp_path'],
        'mode': 'auto',
    }
    if 'vless_encryption' in state:
        reality_expected['encryption'] = state['vless_encryption']
    reality_link = require_unique_vless_link(
        links, state['public_host'], state['client_id'], reality_expected,
        'Subscription endpoint, transport or REALITY credentials do not match',
    )
    if state.get('cdn_domain'):
        cdn_expected = {
            'type': 'xhttp',
            'security': 'tls',
            'sni': state['cdn_domain'],
            'host': state['cdn_domain'],
            'fp': 'chrome',
            'alpn': 'h2,http/1.1',
            'path': state['cdn_xhttp_path'],
            'mode': 'packet-up',
        }
        if 'cdn_vless_encryption' in state:
            cdn_expected['encryption'] = state['cdn_vless_encryption']
        # Legacy CDN states stored a separate cdn_client_id before primary client attach.
        cdn_user = state.get('cdn_client_id') or state['client_id']
        require_unique_vless_link(
            links, cdn_endpoint(state), cdn_user, cdn_expected,
            'Subscription CDN XHTTP/TLS profile does not match',
        )
    return reality_link


def parse_x25519(output):
    values = {}
    for line in output.splitlines():
        if ':' not in line:
            continue
        key, value = line.split(':', 1)
        values[key.lower().replace(' ', '')] = value.strip()
    private = values.get('privatekey', '')
    public = next((values[key] for key in ['password(publickey)', 'password', 'publickey'] if key in values), '')
    if not all(re.fullmatch(r'[A-Za-z0-9_-]{43}', key) for key in [private, public]):
        raise ValueError('Unsupported or incomplete Xray x25519 output')
    return private, public


def parse_vlessenc(output):
    for block in re.split(r'^Authentication:\s*', output, flags=re.M)[1:]:
        if not block.startswith('X25519,'):
            continue
        fields = dict(re.findall(r'^"(decryption|encryption)"\s*:\s*"([^"]+)"\s*,?$', block, flags=re.M))
        decryption = fields.get('decryption', '')
        encryption = fields.get('encryption', '')
        if (re.fullmatch(r'mlkem768x25519plus\.native\.600s\.[A-Za-z0-9_-]{43}', decryption) and
                re.fullmatch(r'mlkem768x25519plus\.native\.0rtt\.[A-Za-z0-9_-]{43}', encryption)):
            return decryption, encryption
        raise ValueError('Incomplete X25519 VLESS encryption pair in Xray output')
    raise ValueError('No complete X25519 VLESS encryption pair in Xray output')


def generate_profile_keys(xray, include_cdn=False):
    private, public = parse_x25519(run([xray, 'x25519'], capture=True).stdout)
    decryption, encryption = parse_vlessenc(run([xray, 'vlessenc'], capture=True).stdout)
    keys = {
        'reality_private_key': private,
        'reality_public_key': public,
        'vless_decryption': decryption,
        'vless_encryption': encryption,
    }
    if include_cdn:
        cdn_decryption, cdn_encryption = parse_vlessenc(run([xray, 'vlessenc'], capture=True).stdout)
        keys['cdn_vless_decryption'] = cdn_decryption
        keys['cdn_vless_encryption'] = cdn_encryption
    return keys


def make_proxy_placeholder():
    prefix = secrets.choice(['192.0.2', '198.51.100', '203.0.113'])
    server = {'address': f'{prefix}.{1 + secrets.randbelow(254)}',
              'port': 1024 + secrets.randbelow(65536 - 1024),
              'users': [{'user': 'CHANGE_ME_' + secrets.token_hex(6),
                         'pass': 'CHANGE_ME_' + secrets.token_urlsafe(18)}]}
    return {'tag': UPSTREAM_PROXY_TAG, 'protocol': 'socks', 'settings': {'servers': [server]}}


def add_pending_proxy(template, placeholder):
    result = copy.deepcopy(template)
    outbounds = result.get('outbounds', [])
    if not outbounds or outbounds[0].get('tag') != 'direct' or outbounds[0].get('protocol') != 'freedom':
        raise ValueError('Expected the fresh 3x-ui template with direct as the default outbound')
    if any(outbound.get('tag') == UPSTREAM_PROXY_TAG for outbound in outbounds):
        raise ValueError('An upstream-proxy outbound already exists; refusing to replace it')
    outbounds.append(placeholder)
    rules = result['routing']['rules']
    rules.append({'type': 'field', 'outboundTag': 'direct', 'enabled': True,
                  'domain': ['domain:youtube.com', 'domain:youtu.be', 'domain:googlevideo.com',
                             'domain:ytimg.com', 'domain:youtube-nocookie.com',
                             'domain:youtubei.googleapis.com', 'domain:youtube.googleapis.com',
                             'domain:youtubeembeddedplayer.googleapis.com', 'domain:ggpht.com',
                             'full:yt3.googleusercontent.com']})
    rules.append({'type': 'field', 'network': 'tcp', 'port': '22',
                  'outboundTag': 'direct', 'enabled': True})
    rules.append({'type': 'field', 'domain': ['full:replace-me.invalid'],
                  'outboundTag': 'direct', 'enabled': False})
    rules.append({'type': 'field', 'network': 'tcp,udp',
                  'outboundTag': UPSTREAM_PROXY_TAG, 'enabled': False})
    return result


def register_pending_proxy(api, state):
    template = api.request('panel/api/xray/getDefaultJsonConfig')
    configured = add_pending_proxy(template, make_proxy_placeholder())
    api.request('panel/api/xray/update', {'xraySetting': json.dumps(configured)}, form=True)
    state['upstream_proxy_available'] = True
    save_state(state)
    return configured


def proxy_setup_notice():
    return '''Optional SOCKS5 outbound: upstream-proxy.
New installations contain RANDOM DEMO IP, port, username and password; replace ALL FOUR in Xray Settings > Outbounds before using it.
Its TCP/UDP rule is initially disabled in Xray Settings > Routing; direct is allowed while this rule is disabled.
After entering real proxy details, enable the tcp,udp -> upstream-proxy rule and save/apply.
When that rule is enabled and the proxy fails, matching traffic stops; it does not fall back to direct.
YouTube domains (including video and image hosts) and outbound SSH (TCP 22) have enabled direct rules ABOVE the proxy rule.
Optional direct domains: replace full:replace-me.invalid in the disabled domain rule ABOVE the proxy rule, then enable it and save/apply.
Use full:example.org for one hostname or domain:example.org for the domain and its subdomains. Never leave an enabled direct-domain rule without domain conditions.
Only explicitly enabled direct rules bypass upstream-proxy while the proxy rule is enabled. Existing private-address/BitTorrent block rules still take precedence.
Re-running the installer does not reset existing proxy details or rule switches.'''


def install_panel(state):
    state['xray'] = install_archive()
    state.update(generate_profile_keys(state['xray'], include_cdn=bool(state.get('cdn_domain'))))
    save_state(state)
    configure_database(state)
    write_file('/etc/systemd/system/x-ui.service', xui_service_unit(), 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', 'x-ui.service'])
    api = wait_panel(state)
    api.login(state)
    api.request('panel/api/inbounds/add', make_inbound(state))
    if state.get('cdn_domain'):
        cdn_inbound = api.request('panel/api/inbounds/add', make_cdn_inbound(state))
        api.request('panel/api/clients/primary/attach', {'inboundIds': [cdn_inbound['id']]})
        api.request('panel/api/hosts/add', make_cdn_host(state, cdn_inbound['id']))
    register_pending_proxy(api, state)
    run(['systemctl', 'restart', 'x-ui.service'])
    state['vless_link'] = verify_deployment(state)
    save_state(state)


def require_new_user(user):
    import pwd
    try:
        pwd.getpwnam(user)
    except KeyError:
        return
    raise RuntimeError('Target user already exists; choose a new username with --user')


def provision_user(state):
    import pwd
    user = state['user']
    require_new_user(user)
    run(['useradd', '--create-home', '--shell', '/bin/bash', user])
    state['sudo_password'] = secrets.token_urlsafe(24)
    run(['chpasswd'], data=f"{user}:{state['sudo_password']}\n")
    account = pwd.getpwnam(user)
    run(['usermod', '--append', '--groups', 'sudo', user])
    ssh_dir = pathlib.Path(account.pw_dir) / '.ssh'
    if ssh_dir.is_symlink():
        raise RuntimeError('Refusing symlinked .ssh directory')
    ssh_dir.mkdir(mode=0o700, exist_ok=True)
    ssh_dir.chmod(0o700)
    os.chown(ssh_dir, account.pw_uid, account.pw_gid)
    authorized = ssh_dir / 'authorized_keys'
    if authorized.is_symlink():
        raise RuntimeError('Refusing symlinked authorized_keys')
    write_file(authorized, state['ssh_public_key_line'] + '\n', 0o600)
    os.chown(authorized, account.pw_uid, account.pw_gid)
    save_state(state)
    verify_sudo(state)


def verify_sudo(state):
    run(['runuser', '-u', state['user'], '--', 'sudo', '-S', '-k', '-p', '', 'true'],
        data=state['sudo_password'] + '\n', capture=True)


def rollback_script():
    return '''#!/bin/bash
set -u
d=/var/lib/proxy-bootstrap
exec 9>/run/proxy-bootstrap.lock
flock -x 9
test -f "$d/committed" && exit 0
systemctl disable --now fail2ban || true
cp "$d/sshd_config.original" /etc/ssh/sshd_config
if /usr/sbin/sshd -t; then
  systemctl daemon-reload
  if test -f "$d/socket-enabled"; then systemctl enable ssh.socket; fi
  if ! test -f "$d/service-enabled"; then systemctl disable ssh.service || true; fi
  if test -f "$d/socket-active"; then
    systemctl stop ssh.service
    systemctl start ssh.socket
  else
    systemctl restart ssh.service
  fi
fi
systemctl disable --now proxy-bootstrap-firewall.service || true
nft list table inet proxy_bootstrap >/dev/null 2>&1 && nft delete table inet proxy_bootstrap
touch "$d/rolled-back"
systemctl disable proxy-bootstrap-rollback.timer || true
'''


def arm_rollback():
    shutil.copy2('/etc/ssh/sshd_config', STATE_DIR / 'sshd_config.original')
    units = [
        ('is-enabled', 'ssh.socket', 'socket-enabled'),
        ('is-active', 'ssh.socket', 'socket-active'),
        ('is-enabled', 'ssh.service', 'service-enabled'),
    ]
    for action, unit, marker in units:
        if run(['systemctl', action, '--quiet', unit], check=False).returncode == 0:
            (STATE_DIR / marker).touch()
    write_file(STATE_DIR / 'rollback.sh', rollback_script(), 0o700)
    write_file('/etc/systemd/system/' + ROLLBACK + '.service', f'''[Unit]
Description=Restore SSH access after incomplete proxy setup
[Service]
Type=oneshot
ExecStart=/bin/bash {STATE_DIR}/rollback.sh
''', 0o644)
    write_file('/etc/systemd/system/' + ROLLBACK + '.timer', '''[Unit]
Description=Rollback unconfirmed proxy SSH changes
[Timer]
OnActiveSec=10min
AccuracySec=1s
[Install]
WantedBy=timers.target
''', 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', '--now', ROLLBACK + '.timer'])


def apply_firewall(ports):
    rules = firewall_rules(ports)
    current = json.loads(run(['nft', '-j', 'list', 'ruleset'], capture=True).stdout)
    exists = any(item.get('table', {}).get('family') == 'inet' and
                 item.get('table', {}).get('name') == 'proxy_bootstrap'
                 for item in current.get('nftables', []))
    transaction = ('delete table inet proxy_bootstrap\n' if exists else '') + rules
    run(['nft', '-c', '-f', '-'], data=transaction)
    run(['nft', '-f', '-'], data=transaction)
    write_file('/etc/proxy-bootstrap.nft', rules, 0o600)


def restart_ssh(config):
    candidate = STATE_DIR / 'sshd_config.candidate'
    write_file(candidate, config, 0o600)
    run(['/usr/sbin/sshd', '-t', '-f', str(candidate)])
    write_file('/etc/ssh/sshd_config', config, 0o644)
    run(['systemctl', 'enable', 'ssh.service'])
    run(['systemctl', 'disable', '--now', 'ssh.socket'], check=False)
    run(['systemctl', 'restart', 'ssh.service'])


def configure_ssh_and_firewall(state):
    arm_rollback()
    ports = [state['old_port'], state['ssh_port']]
    apply_firewall(ports)
    write_file('/etc/systemd/system/proxy-bootstrap-firewall.service', firewall_service_unit(), 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', 'proxy-bootstrap-firewall.service'])
    original = (STATE_DIR / 'sshd_config.original').read_text()
    restart_ssh(''.join(f'Port {p}\n' for p in sorted(set(ports))) + original)
    state['phase'] = 'prepared'
    save_state(state)


def configure_fail2ban(state):
    write_file('/etc/fail2ban/jail.d/proxy-bootstrap.local', f'''[sshd]
enabled = true
backend = systemd
port = {state['ssh_port']}
banaction = nftables-multiport
maxretry = 5
findtime = 10m
bantime = 1h
''', 0o644)
    run(['systemctl', 'enable', '--now', 'fail2ban'])
    run(['systemctl', 'restart', 'fail2ban'])
    poll_until(
        lambda: True if run(['fail2ban-client', 'status', 'sshd'], capture=True, check=False).returncode == 0 else None,
        attempts=10, delay=1, error_message='Fail2ban sshd jail did not start',
    )


def preflight(options):
    require_new_user(options['user'])
    if not pathlib.Path('/run/systemd/system').exists():
        raise RuntimeError('Target must run systemd')
    release = dict(line.split('=', 1) for line in pathlib.Path('/etc/os-release').read_text().splitlines() if '=' in line)
    if release.get('ID', '').strip('"') not in ('ubuntu', 'debian'):
        raise RuntimeError('Only Ubuntu and Debian are supported')
    if XUI_DIR.exists() or DB_PATH.exists():
        raise RuntimeError('Existing 3x-ui installation detected; refusing to overwrite it')
    if shutil.which('nft'):
        rules = json.loads(run(['nft', '-j', 'list', 'ruleset'], capture=True).stdout)
        if any('table' in item for item in rules.get('nftables', [])):
            raise RuntimeError('Existing nftables tables found; use a fresh VM')
    if shutil.which('iptables-save'):
        if re.search(r'^-A |^:\S+ DROP ', run(['iptables-save'], capture=True).stdout, re.M):
            raise RuntimeError('Existing iptables policy found; use a fresh VM')
    ufw = pathlib.Path('/etc/ufw/ufw.conf')
    if ufw.exists() and re.search(r'^ENABLED=yes$', ufw.read_text(), re.M):
        raise RuntimeError('Existing UFW configuration is enabled; use a fresh VM')
    service_ports = [80, 443, options['ui_port'], options['sub_port'], options['nginx_port']]
    if options.get('cdn_domain'):
        service_ports.append(options['cdn_port'])
    if options['old_port'] in service_ports:
        raise RuntimeError(f"Initial SSH port {options['old_port']} collides with a required service port")
    ports_to_check = list(service_ports)
    if options['ssh_port'] != options['old_port']:
        ports_to_check.append(options['ssh_port'])
    for port in ports_to_check:
        with socket.socket() as probe:
            try:
                probe.bind(('0.0.0.0', port))
            except OSError:
                raise RuntimeError(f'Target port {port} is already occupied')


def install_dependencies(skip_upgrade):
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='a')
    run(['apt-get', 'update'], env=env)
    if not skip_upgrade:
        run(['apt-get', '-y', '-o', 'Dpkg::Options::=--force-confold', 'upgrade'], env=env)
    run(['apt-get', 'install', '-y', 'curl', 'openssl', 'ca-certificates', 'sudo', 'openssh-server',
         'nftables', 'fail2ban', 'python3-systemd', 'python3-bcrypt',
         'iproute2', 'procps', 'kmod', 'util-linux', 'nginx', 'certbot'], env=env)
    run(['systemctl', 'disable', '--now', 'fail2ban'])


def build_initial_state(options):
    state = dict(
        options,
        phase='installing',
        ipv6=ipv6_enabled(),
        panel_user='admin',
        panel_password=secrets.token_urlsafe(24),
        panel_path='/' + secrets.token_hex(12) + '/',
        sub_path='/' + secrets.token_hex(12) + '/',
        sub_json_path='/' + secrets.token_hex(12) + '/',
        xhttp_path='/api/' + secrets.token_hex(4),
        client_id=str(uuid.uuid4()),
        sub_id=secrets.token_hex(12),
        short_id=secrets.token_hex(8),
        spider_x='/' + secrets.token_hex(8),
    )
    if options.get('cdn_domain'):
        state['cdn_xhttp_path'] = '/cdn/' + secrets.token_hex(4)
    return state


def enable_bbr():
    run(['modprobe', 'tcp_bbr'], check=False)
    available = run(['sysctl', '-n', 'net.ipv4.tcp_available_congestion_control'], capture=True).stdout.split()
    if 'bbr' in available:
        write_file('/etc/sysctl.d/90-proxy-bootstrap.conf',
                   'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n', 0o644)
        run(['sysctl', '-p', '/etc/sysctl.d/90-proxy-bootstrap.conf'])
    else:
        print('BBR is not available in this kernel; keeping the existing congestion control.', flush=True)


def remote_prepare(options):
    if (STATE_DIR / 'state.json').exists():
        state = load_state()
        if state['phase'] != 'complete' or (STATE_DIR / 'rolled-back').exists():
            raise RuntimeError('Incomplete previous deployment. Inspect /var/lib/proxy-bootstrap; no automatic overwrite.')
        checked_keys = ['user', 'ssh_port', 'ui_port', 'sub_port', 'nginx_port', 'domain', 'cdn_domain', 'public_host']
        if state.get('cdn_domain') or options.get('cdn_domain'):
            checked_keys.append('cdn_port')
        for key in checked_keys:
            if state.get(key) != options.get(key):
                raise RuntimeError('Existing deployment has different option: ' + key)
        if (state.get('cdn_domain') or options.get('cdn_domain')) and cdn_endpoint(state) != cdn_endpoint(options):
            raise RuntimeError('Existing deployment has different option: cdn_address')
        state['vless_link'] = verify_deployment(state)
        save_state(state)
        install_cli_menu()
        print('Existing deployment verified; credentials preserved.', flush=True)
        return
    preflight(options)
    install_dependencies(options['skip_upgrade'])
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    STATE_DIR.chmod(0o700)
    state = build_initial_state(options)
    save_state(state)
    pathlib.Path(INSTALLED_SCRIPT).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(pathlib.Path(__file__).resolve(), INSTALLED_SCRIPT)
    pathlib.Path(INSTALLED_SCRIPT).chmod(0o700)
    provision_user(state)
    configure_web_stack(state)
    install_panel(state)
    enable_bbr()
    configure_ssh_and_firewall(state)


def remote_finalize(state):
    if state['phase'] == 'complete':
        return
    if state['phase'] != 'prepared' or (STATE_DIR / 'rolled-back').exists():
        raise RuntimeError('Deployment is not prepared or rollback has fired')
    restart_ssh(final_ssh_config(state['ssh_port']))
    apply_firewall([state['ssh_port']])
    state['phase'] = 'finalized'
    save_state(state)


def verify_listeners(state):
    output = run(['ss', '-H', '-lnt'], capture=True).stdout
    listeners = [line.split()[3] for line in output.splitlines()]
    loopback_ports = [state['ui_port'], state['sub_port'], state['nginx_port']]
    if state.get('cdn_domain'):
        loopback_ports.append(state['cdn_port'])
    for port in loopback_ports:
        matches = [address for address in listeners if address.endswith(':' + str(port))]
        if matches != ['127.0.0.1:' + str(port)]:
            raise RuntimeError(f'Service {port} is not bound exclusively to IPv4 loopback')
    for port in [80, 443, state['ssh_port']]:
        if not any(address.endswith(':' + str(port)) for address in listeners):
            raise RuntimeError(f'Required listener {port} is missing')
    effective = run(['/usr/sbin/sshd', '-T'], capture=True).stdout
    for setting in ['permitrootlogin no', 'passwordauthentication no', 'kbdinteractiveauthentication no']:
        if setting not in effective.splitlines():
            raise RuntimeError('SSH policy is not effective: ' + setting)


def remote_commit(state):
    if state['phase'] not in ('finalized', 'complete') or (STATE_DIR / 'rolled-back').exists():
        raise RuntimeError('Deployment cannot be committed')
    verify_deployment(state)
    verify_listeners(state)
    if state['phase'] != 'complete':
        configure_fail2ban(state)
        state['phase'] = 'complete'
        save_state(state)
        (STATE_DIR / 'committed').touch(mode=0o600)
        run(['systemctl', 'disable', '--now', ROLLBACK + '.timer'])


def publish_credentials(state):
    domain = state['domain']
    report = {
        'domain': domain,
        'cdn_domain': state.get('cdn_domain'),
        'cdn_address': state.get('cdn_address'),
        'site_url': f'https://{domain}/',
        'panel_url': f"https://{domain}{state['panel_path']}",
        'panel_path': state['panel_path'],
        'panel_user': state['panel_user'],
        'panel_password': state['panel_password'],
        'subscription_url': f"https://{domain}{state['sub_path']}{state['sub_id']}",
        'subscription_json_url': f"https://{domain}{state['sub_json_path']}{state['sub_id']}",
        'sub_id': state['sub_id'],
        'sub_path': state['sub_path'],
        'xhttp_path': state['xhttp_path'],
        'cdn_xhttp_path': state.get('cdn_xhttp_path'),
        'vless_link': state.get('vless_link', ''),
        'sudo_password': state.get('sudo_password'),
        'upstream_proxy_available': state.get('upstream_proxy_available', False),
    }
    script = pathlib.Path(__file__).resolve()
    destination = script.with_name(script.name + '.result')
    write_file(destination, json.dumps(report) + '\n')
    owner = script.stat()
    os.chown(destination, owner.st_uid, owner.st_gid)


def remote_main(argv):
    import fcntl
    if os.geteuid() != 0:
        raise RuntimeError('Remote phases require root through sudo')
    # Standard 0022 umask ensures apt and certbot --webroot create nginx-readable challenge files;
    # sensitive state/credentials/DB files explicitly set 0600/0700.
    os.umask(0o022)
    with open('/run/proxy-bootstrap.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        phase = argv[0]
        if phase == 'prepare':
            remote_prepare(json.loads(base64.b64decode(argv[1])))
            publish_credentials(load_state())
        elif phase == 'finalize':
            remote_finalize(load_state())
        elif phase == 'commit':
            remote_commit(load_state())
        else:
            raise RuntimeError('Unknown remote phase')


def handoff(remote):
    remote.prepare()
    remote.save_credentials()
    remote.probe()
    remote.finalize()
    remote.probe()
    remote.commit()


class SSHRemote:
    def __init__(self, args, directory):
        self.args = args
        self.directory = pathlib.Path(directory)
        self.control = str(self.directory / 'ssh.sock')
        self.known_hosts = str(self.directory / 'known_hosts')
        self.remote_script = None
        self.result = None
        self.bootstrap_is_root = False
        self.initial_ssh = ['ssh', '-i', str(pathlib.Path(args.identity).expanduser().resolve()),
                        '-o', 'IdentitiesOnly=yes', '-o', 'ServerAliveInterval=30',
                        '-o', 'ServerAliveCountMax=3', '-o', 'ControlPath=' + self.control]
        if args.port:
            self.initial_ssh += ['-p', str(args.port)]

    def bootstrap(self):
        a = self.args
        public_key_file = pathlib.Path(a.public_key).expanduser()
        ssh_public_key_line = public_key_file.read_text().strip()
        if '\n' in ssh_public_key_line or not re.fullmatch(
            r'(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-[^ ]+) [A-Za-z0-9+/=]+(?: [^\r\n]*)?', ssh_public_key_line
        ):
            raise RuntimeError('Expected one plain OpenSSH public key without authorized_keys options')
        run(['ssh-keygen', '-lf', str(public_key_file)], capture=True)
        run(self.initial_ssh + ['-o', 'ControlMaster=yes', '-o', 'ControlPersist=600', '-f', '-N', a.target])
        options = {k: v for k, v in vars(a).items() if k != 'public_key'}
        options['public_host'] = a.public_host or a.domain
        facts = run(
            self.initial_ssh + [a.target, "printf '%s\\n' \"$SSH_CONNECTION\"; cat /etc/ssh/ssh_host_ed25519_key.pub; command -v python3; id -u"],
            capture=True,
        ).stdout.splitlines()
        if len(facts) != 4:
            raise RuntimeError('Target needs Python 3 and an Ed25519 SSH host key')
        ssh_conn, host_ed25519_key, python_bin, uid = facts
        conn_parts = ssh_conn.split()
        if len(conn_parts) < 4 or not python_bin.startswith('/'):
            raise RuntimeError('Target needs Python 3, an Ed25519 SSH host key, and a standard TCP SSH_CONNECTION')
        _, _, listen_ip, old_port = conn_parts[:4]
        self.bootstrap_is_root = uid == '0'
        options['old_port'] = int(old_port)
        options['listen_ip'] = str(ipaddress.ip_address(listen_ip))
        options['ssh_public_key_line'] = ssh_public_key_line
        write_file(self.known_hosts, 'proxy-bootstrap-target ' + host_ed25519_key + '\n')
        self.payload = base64.b64encode(json.dumps(options).encode()).decode()
        remote_directory = run(self.initial_ssh + [a.target, 'umask 077; mktemp -d /tmp/proxy-bootstrap.XXXXXXXX'], capture=True).stdout.strip()
        if not re.fullmatch(r'/tmp/proxy-bootstrap\.[A-Za-z0-9]+', remote_directory):
            raise RuntimeError('Unexpected remote temporary path')
        self.remote_script = remote_directory + '/deploy_proxy.py'
        source = pathlib.Path(__file__).resolve().read_text()
        run(self.initial_ssh + [a.target, 'cat > ' + shlex.quote(self.remote_script)], data=source)

    def phase(self, name):
        argv = ['python3', self.remote_script, '--remote', name]
        if not self.bootstrap_is_root:
            argv = ['sudo', '--'] + argv
        if name == 'prepare':
            argv.append(self.payload)
        return run(self.initial_ssh + ['-tt', self.args.target, shlex.join(argv)], terminal=True)

    def prepare(self):
        self.phase('prepare')

    def save_credentials(self):
        output = run(self.initial_ssh + [self.args.target, 'cat -- ' + shlex.quote(self.remote_script + '.result')], capture=True).stdout
        self.result = json.loads(output)
        directory = pathlib.Path.home() / '.local/state/proxy-bootstrap'
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        filename = self.args.name + '-' + self.args.target.replace('@', '-') + '.json'
        destination = directory / filename
        report = dict(self.result, target=self.args.target, user=self.args.user, ssh_port=self.args.ssh_port)
        write_file(destination, json.dumps(report, indent=2) + '\n')
        with destination.open('rb') as saved:
            os.fsync(saved.fileno())
        print('Recovery credentials saved (mode 600): ' + str(destination), flush=True)
        print('Linux sudo password: ' + str(self.result['sudo_password']), flush=True)

    def probe_command(self):
        return ['ssh', '-i', str(pathlib.Path(self.args.identity).expanduser().resolve()),
                '-p', str(self.args.ssh_port), '-l', self.args.user,
                '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                '-o', 'PreferredAuthentications=publickey', '-o', 'ControlMaster=no',
                '-o', 'ControlPath=none', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + self.known_hosts,
                '-o', 'HostKeyAlias=proxy-bootstrap-target', '-o', 'HostKeyAlgorithms=ssh-ed25519',
                '-o', 'ConnectTimeout=10', self.args.target.split('@')[-1], 'id -un']

    def probe(self):
        def check():
            result = run(self.probe_command(), capture=True, check=False)
            if result.returncode == 0 and result.stdout.strip() == self.args.user:
                print('New SSH key login verified.', flush=True)
                return True
            return None

        poll_until(check, attempts=5, delay=2,
                   error_message='New SSH key login failed. Automatic rollback remains armed for 10 minutes.')

    def finalize(self):
        self.phase('finalize')

    def commit(self):
        self.phase('commit')

    def close(self):
        if self.remote_script:
            cleanup = 'rm -f -- ' + shlex.join([self.remote_script, self.remote_script + '.result'])
            cleanup += '; rmdir -- ' + shlex.quote(str(pathlib.PurePosixPath(self.remote_script).parent))
            run(self.initial_ssh + [self.args.target, cleanup], check=False)
        run(self.initial_ssh + ['-O', 'exit', self.args.target], check=False)


def site_crawl_files(domain, urls):
    robots = f'User-agent: *\nAllow: /\n\nSitemap: https://{domain}/sitemap.xml\n'
    sitemap = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + ''.join(f'  <url><loc>https://{domain}{u}</loc></url>\n' for u in urls)
        + '</urlset>\n'
    )
    return robots, sitemap


def static_site_files(domain):
    brand = domain.split('.')[0].replace('-', ' ').title()

    def page(title, description, canonical, active, body, extra_script=''):
        nav_items = [('/', 'Home'), ('/notes/', 'Notes'), ('/tools/', 'Tools'), ('/about/', 'About')]
        nav_parts = []
        for href, label in nav_items:
            active_attr = ' aria-current="page"' if href == active else ''
            nav_parts.append(f'<a href="{href}"{active_attr}>{label}</a>')
        nav_html = ''.join(nav_parts)
        return (
            f'<!DOCTYPE html>\n<html lang="en">\n<head>\n'
            f'  <meta charset="UTF-8">\n'
            f'  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
            f'  <title>{title}</title>\n'
            f'  <meta name="description" content="{description}">\n'
            f'  <link rel="canonical" href="https://{domain}{canonical}">\n'
            f'  <link rel="icon" type="image/svg+xml" href="/favicon.svg">\n'
            f'  <link rel="stylesheet" href="/assets/style.css">\n'
            f'</head>\n<body>\n'
            f'  <header class="site-header"><div class="wrap header-inner">'
            f'<a class="brand" href="/">{SITE_LOGO_SVG}<span>{brand}</span></a>'
            f'<nav class="nav" aria-label="Primary">{nav_html}</nav></div></header>\n'
            f'  <main class="wrap">\n{body}\n  </main>\n'
            f'  <footer class="site-footer"><div class="wrap footer-inner">'
            f'<span>&copy; 2026 {brand}</span>'
            f'<span>Static HTML &middot; No trackers &middot; <a href="/sitemap.xml">Sitemap</a></span>'
            f'</div></footer>\n{extra_script}</body>\n</html>\n'
        )

    urls = ['/', '/notes/', '/notes/wavetable-aliasing.html', '/notes/small-room-modes.html',
            '/notes/delay-time-math.html', '/tools/', '/about/']
    robots, sitemap = site_crawl_files(domain, urls)
    style_css = ''':root {
  --bg: #f7f8fa; --surface: #ffffff; --text: #161b22; --muted: #59636e;
  --border: #d8dee4; --accent: #0f766e; --accent-soft: #e6f4f1; --code-bg: #eef2f6; --radius: 10px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117; --surface: #151b23; --text: #e6edf3; --muted: #8b949e;
    --border: #2b333e; --accent: #4fd1a5; --accent-soft: #132c28; --code-bg: #1c232d;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif; line-height: 1.65; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 820px; margin: 0 auto; padding: 0 1.25rem; }
.site-header { border-bottom: 1px solid var(--border); background: var(--surface); }
.header-inner { display: flex; align-items: center; justify-content: space-between; gap: 1rem; min-height: 62px; flex-wrap: wrap; }
.brand { display: inline-flex; align-items: center; gap: 0.55rem; font-weight: 700; font-size: 1.05rem; color: var(--text); }
.brand svg { width: 26px; height: 26px; display: block; }
.nav { display: flex; gap: 1.25rem; font-size: 0.94rem; }
.nav a { color: var(--muted); font-weight: 500; }
.nav a[aria-current="page"], .nav a:hover { color: var(--text); text-decoration: none; }
main { padding: 2.5rem 0 3.5rem; }
.hero { margin-bottom: 2.25rem; }
.eyebrow { display: inline-block; font-size: 0.78rem; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase;
  color: var(--accent); background: var(--accent-soft); padding: 0.2rem 0.55rem; border-radius: 999px; margin-bottom: 0.75rem; }
h1 { margin: 0 0 0.75rem; font-size: clamp(1.7rem, 4vw, 2.25rem); line-height: 1.2; }
h2 { margin: 1.9rem 0 0.8rem; font-size: 1.28rem; }
h3 { margin: 0 0 0.4rem; font-size: 1.04rem; }
.lead { color: var(--muted); font-size: 1.04rem; max-width: 62ch; margin: 0; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 1rem; margin: 1.25rem 0 2rem; }
.card, .post-item, .tool-box, article { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.2rem 1.3rem; }
.card p, .post-item p { margin: 0.4rem 0 0; color: var(--muted); font-size: 0.94rem; }
.post-list { list-style: none; padding: 0; margin: 0; display: grid; gap: 0.85rem; }
.post-meta { font-size: 0.82rem; color: var(--muted); margin-bottom: 0.35rem; display: flex; gap: 0.75rem; flex-wrap: wrap; }
.post-title { font-size: 1.08rem; font-weight: 600; color: var(--text); }
article { padding: 1.7rem; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.9em; }
code { background: var(--code-bg); padding: 0.12rem 0.35rem; border-radius: 5px; }
pre { background: var(--code-bg); padding: 1rem; border-radius: 8px; overflow-x: auto; }
pre code { background: none; padding: 0; }
table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.93rem; }
th, td { text-align: left; padding: 0.55rem 0.7rem; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; font-size: 0.84rem; text-transform: uppercase; }
.tool-box { margin-bottom: 1.4rem; }
.controls { display: flex; flex-wrap: wrap; gap: 0.85rem; align-items: flex-end; margin: 0.85rem 0 1rem; }
.field { display: flex; flex-direction: column; gap: 0.3rem; min-width: 120px; }
.field label { font-size: 0.82rem; color: var(--muted); font-weight: 500; }
input[type="number"], select { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 0.48rem 0.65rem; font-size: 0.95rem; }
button { background: var(--accent); color: #0b1412; border: none; border-radius: 7px; padding: 0.52rem 1rem; font-size: 0.93rem; font-weight: 600; cursor: pointer; }
.result-banner { background: var(--code-bg); border-radius: 8px; padding: 0.75rem 1rem; font-family: ui-monospace, monospace; font-size: 0.96rem; }
.site-footer { border-top: 1px solid var(--border); padding: 1.5rem 0; color: var(--muted); font-size: 0.86rem; }
.footer-inner { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 0.75rem; }
'''
    tools_js = '''(function () {
  "use strict";
  const bpmInput = document.getElementById("bpm-input");
  const delayBody = document.getElementById("delay-table-body");
  function renderDelayTable() {
    if (!bpmInput || !delayBody) return;
    const bpm = Math.max(20, Math.min(300, parseFloat(bpmInput.value) || 120));
    const q = 60000 / bpm;
    const divs = [["1/1", 4], ["1/2", 2], ["1/4", 1], ["1/8", 0.5], ["1/16", 0.25], ["1/32", 0.125]];
    delayBody.innerHTML = divs.map(([n, m]) => {
      const s = q * m;
      return `<tr><td>${n}</td><td>${s.toFixed(2)} ms</td><td>${(s * 1.5).toFixed(2)} ms</td><td>${(s * 2 / 3).toFixed(2)} ms</td></tr>`;
    }).join("");
  }
  if (bpmInput) { bpmInput.addEventListener("input", renderDelayTable); renderDelayTable(); }

  const noteSel = document.getElementById("note-select");
  const octSel = document.getElementById("octave-select");
  const refIn = document.getElementById("a4-ref");
  const freqOut = document.getElementById("freq-output");
  const names = ["C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "B"];
  function updatePitch() {
    if (!noteSel || !octSel || !refIn || !freqOut) return;
    const n = parseInt(noteSel.value, 10), o = parseInt(octSel.value, 10);
    const a4 = Math.max(415, Math.min(466, parseFloat(refIn.value) || 440));
    const midi = (o + 1) * 12 + n, f = a4 * Math.pow(2, (midi - 69) / 12);
    freqOut.textContent = `${names[n]}${o} (MIDI ${midi}) = ${f.toFixed(2)} Hz · period ${(1000 / f).toFixed(3)} ms · λ ≈ ${(343 / f).toFixed(2)} m`;
  }
  [noteSel, octSel, refIn].forEach((el) => { if (el) el.addEventListener("input", updatePitch); });
  updatePitch();

  const fIn = document.getElementById("tone-freq");
  const wSel = document.getElementById("tone-wave");
  const btn = document.getElementById("tone-toggle");
  const st = document.getElementById("tone-status");
  let ctx = null, osc = null, gain = null;
  function stopTone() {
    if (osc) { try { osc.stop(); } catch (_) {} osc.disconnect(); osc = null; }
    if (gain) { gain.disconnect(); gain = null; }
    if (btn) btn.textContent = "Play Reference Tone";
    if (st) st.textContent = "Stopped";
  }
  function startTone() {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) { if (st) st.textContent = "Web Audio API unavailable"; return; }
    if (!ctx) ctx = new AC();
    if (ctx.state === "suspended") ctx.resume();
    const f = Math.max(40, Math.min(12000, parseFloat(fIn.value) || 440));
    osc = ctx.createOscillator(); gain = ctx.createGain();
    osc.type = wSel ? wSel.value : "sine";
    osc.frequency.setValueAtTime(f, ctx.currentTime);
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    osc.connect(gain); gain.connect(ctx.destination); osc.start();
    btn.textContent = "Stop Tone"; st.textContent = `Playing ${osc.type} @ ${f.toFixed(1)} Hz (-22 dBFS)`;
  }
  if (btn) btn.addEventListener("click", () => { if (osc) stopTone(); else startTone(); });
  if (fIn) fIn.addEventListener("input", () => {
    if (osc && ctx) {
      const f = Math.max(40, Math.min(12000, parseFloat(fIn.value) || 440));
      osc.frequency.setValueAtTime(f, ctx.currentTime);
      st.textContent = `Playing ${osc.type} @ ${f.toFixed(1)} Hz (-22 dBFS)`;
    }
  });
  if (wSel) wSel.addEventListener("change", () => {
    if (osc) { osc.type = wSel.value; st.textContent = `Playing ${osc.type} @ ${(parseFloat(fIn.value) || 440).toFixed(1)} Hz (-22 dBFS)`; }
  });
})();
'''
    home_body = '''    <section class="hero">
      <span class="eyebrow">Audio DSP &amp; Acoustics</span>
      <h1>Small studio notes and zero-dependency audio tools.</h1>
      <p class="lead">An independent notebook covering synthesis fundamentals, room acoustics math, and quick browser utilities for mixing and sound design.</p>
    </section>
    <section>
      <h2>Browser Utilities</h2>
      <div class="grid">
        <div class="card"><h3><a href="/tools/#delay">BPM to Delay Time</a></h3><p>Straight, dotted, and triplet timings in milliseconds for delays, LFOs, and reverb pre-delay.</p></div>
        <div class="card"><h3><a href="/tools/#pitch">Note &amp; Wavelength</a></h3><p>Convert pitch to frequency with custom A4 reference, cycle period, and acoustic wavelength.</p></div>
        <div class="card"><h3><a href="/tools/#tone">Reference Tone</a></h3><p>Lightweight Web Audio oscillator for monitor checks, tuning, and room-mode listening.</p></div>
      </div>
    </section>
    <section>
      <h2>Recent Notes</h2>
      <ul class="post-list">
        <li class="post-item"><div class="post-meta"><span>2026-11-18</span><span>DSP</span></div><a class="post-title" href="/notes/wavetable-aliasing.html">Band-limited wavetables and why naive sawtooths alias</a><p>How mip-mapped wavetable banks keep upper harmonics below Nyquist without heavy oversampling.</p></li>
        <li class="post-item"><div class="post-meta"><span>2026-10-29</span><span>Acoustics</span></div><a class="post-title" href="/notes/small-room-modes.html">Calculating axial modes in a small home studio</a><p>Why low-end peaks cluster around 60–140 Hz in rectangular rooms and how placement helps before EQ.</p></li>
        <li class="post-item"><div class="post-meta"><span>2026-10-12</span><span>Mixing</span></div><a class="post-title" href="/notes/delay-time-math.html">Tempo-synced pre-delay and decay times that sit in the groove</a><p>Using 1/64 and 1/32 values for reverb pre-delay so vocals stay upfront without cluttering the snare.</p></li>
      </ul>
    </section>'''
    notes_index_body = '''    <section class="hero"><span class="eyebrow">Archive</span><h1>Notes</h1><p class="lead">Short technical write-ups on digital oscillators, acoustic measurements, and mixing math.</p></section>
    <ul class="post-list">
      <li class="post-item"><div class="post-meta"><span>2026-11-18</span><span>DSP</span></div><a class="post-title" href="/notes/wavetable-aliasing.html">Band-limited wavetables and why naive sawtooths alias</a><p>Why stepping through an unfiltered ramp folds harmonics back into the audible band.</p></li>
      <li class="post-item"><div class="post-meta"><span>2026-10-29</span><span>Acoustics</span></div><a class="post-title" href="/notes/small-room-modes.html">Calculating axial modes in a small home studio</a><p>Axial mode formula, practical placement rules, and corner bass trapping.</p></li>
      <li class="post-item"><div class="post-meta"><span>2026-10-12</span><span>Mixing</span></div><a class="post-title" href="/notes/delay-time-math.html">Tempo-synced pre-delay and decay times that sit in the groove</a><p>Turning BPM into clean millisecond targets for vocal slapbacks and plate tails.</p></li>
    </ul>'''
    note1_body = '''    <article>
      <div class="post-meta"><span>2026-11-18</span><span>DSP</span><span><a href="/notes/">&larr; All notes</a></span></div>
      <h1>Band-limited wavetables and why naive sawtooths alias</h1>
      <p>Writing a trivial digital sawtooth oscillator takes two lines of code, yet above C5 at 48 kHz metallic inharmonic artifacts creep in because harmonics above <code>fs / 2</code> fold back into the audible band.</p>
      <pre><code>phase += freq / sampleRate;
if (phase >= 1.0) phase -= 1.0;
sample = 2.0 * phase - 1.0;</code></pre>
      <p>Precomputing octave-spaced wavetable mip-maps via inverse FFT removes every partial above the Nyquist limit for each pitch range while keeping CPU cost minimal.</p>
    </article>'''
    note2_body = '''    <article>
      <div class="post-meta"><span>2026-10-29</span><span>Acoustics</span><span><a href="/notes/">&larr; All notes</a></span></div>
      <h1>Calculating axial modes in a small home studio</h1>
      <p>In rectangular rooms, parallel walls create standing waves whenever half a wavelength fits evenly between them: <code>f(n) = (n * 343) / (2 * L)</code>.</p>
      <p>Sitting around 38% from the front wall avoids central nulls, and deep corner mineral-wool traps damp low-frequency pressure zones far better than thin foam.</p>
      <p>Sweep room frequencies with the <a href="/tools/#tone">Reference Tone</a> utility.</p>
    </article>'''
    note3_body = '''    <article>
      <div class="post-meta"><span>2026-10-12</span><span>Mixing</span><span><a href="/notes/">&larr; All notes</a></span></div>
      <h1>Tempo-synced pre-delay and decay times that sit in the groove</h1>
      <p>Computing pre-delay and RT60 directly from project tempo keeps reverb tails rhythmic and transparent:</p>
      <pre><code>quarter_ms = 60000 / BPM
dotted_ms  = straight_ms * 1.5
triplet_ms = straight_ms * (2 / 3)</code></pre>
      <p>Try your session tempo in the <a href="/tools/#delay">BPM to Delay Time calculator</a>.</p>
    </article>'''
    tools_body = '''    <section class="hero"><span class="eyebrow">Utilities</span><h1>Studio Tools</h1><p class="lead">Everything runs locally in your browser using plain JavaScript and the Web Audio API.</p></section>
    <section id="delay" class="tool-box">
      <h2>BPM to Delay Time</h2>
      <div class="controls"><div class="field"><label for="bpm-input">Tempo (BPM)</label><input id="bpm-input" type="number" min="20" max="300" step="0.5" value="120"></div></div>
      <table><thead><tr><th>Division</th><th>Straight</th><th>Dotted</th><th>Triplet</th></tr></thead><tbody id="delay-table-body"></tbody></table>
    </section>
    <section id="pitch" class="tool-box">
      <h2>Note to Frequency &amp; Wavelength</h2>
      <div class="controls">
        <div class="field"><label for="note-select">Note</label><select id="note-select"><option value="0">C</option><option value="1">C#</option><option value="2">D</option><option value="3">D#</option><option value="4">E</option><option value="5">F</option><option value="6">F#</option><option value="7">G</option><option value="8">G#</option><option value="9" selected>A</option><option value="10">A#</option><option value="11">B</option></select></div>
        <div class="field"><label for="octave-select">Octave</label><select id="octave-select"><option value="1">1</option><option value="2">2</option><option value="3">3</option><option value="4" selected>4</option><option value="5">5</option><option value="6">6</option></select></div>
        <div class="field"><label for="a4-ref">A4 Reference (Hz)</label><input id="a4-ref" type="number" min="415" max="466" step="0.5" value="440"></div>
      </div>
      <div id="freq-output" class="result-banner">A4 (MIDI 69) = 440.00 Hz</div>
    </section>
    <section id="tone" class="tool-box">
      <h2>Web Audio Reference Tone</h2>
      <div class="controls">
        <div class="field"><label for="tone-freq">Frequency (Hz)</label><input id="tone-freq" type="number" min="40" max="12000" step="1" value="440"></div>
        <div class="field"><label for="tone-wave">Waveform</label><select id="tone-wave"><option value="sine" selected>Sine</option><option value="triangle">Triangle</option><option value="sawtooth">Sawtooth</option><option value="square">Square</option></select></div>
        <button id="tone-toggle" type="button">Play Reference Tone</button>
      </div>
      <div id="tone-status" class="result-banner">Stopped</div>
    </section>'''
    about_body = f'''    <article>
      <span class="eyebrow">About</span>
      <h1>About {brand}</h1>
      <p>{brand} is a lightweight personal reference site for audio programming, synthesis, and practical mixing math. All pages are hand-written static HTML, CSS, and vanilla JavaScript with zero external dependencies.</p>
    </article>'''
    return {
        'favicon.svg': SITE_LOGO_SVG + '\n',
        'robots.txt': robots,
        'sitemap.xml': sitemap,
        'assets/style.css': style_css,
        'assets/tools.js': tools_js,
        'index.html': page(f'{brand} — Audio DSP Notes & Studio Utilities',
                           'Practical audio DSP notes, room acoustics guides, and browser studio utilities.',
                           '/', '/', home_body),
        'notes/index.html': page(f'Notes — {brand}', 'Audio DSP and acoustics notes.', '/notes/', '/notes/', notes_index_body),
        'notes/wavetable-aliasing.html': page(f'Band-limited wavetables — {brand}',
                                              'How mip-mapped wavetables avoid aliasing.',
                                              '/notes/wavetable-aliasing.html', '/notes/', note1_body),
        'notes/small-room-modes.html': page(f'Axial modes in small rooms — {brand}',
                                            'Estimating standing waves in rectangular rooms.',
                                            '/notes/small-room-modes.html', '/notes/', note2_body),
        'notes/delay-time-math.html': page(f'Tempo-synced delay times — {brand}',
                                           'Converting BPM to milliseconds for delays and reverb.',
                                           '/notes/delay-time-math.html', '/notes/', note3_body),
        'tools/index.html': page(f'Studio Tools — {brand}',
                                 'BPM to delay calculator, pitch converter, and reference tone generator.',
                                 '/tools/', '/tools/', tools_body,
                                 extra_script='  <script src="/assets/tools.js" defer></script>\n'),
        'about/index.html': page(f'About — {brand}', f'About {brand}.', '/about/', '/about/', about_body),
    }


def cdn_static_site_files(cdn_domain):
    brand = cdn_domain.split('.')[0].replace('-', ' ').title() + ' Lab'
    css = ''':root { --bg: #f6f4ef; --paper: #ffffff; --ink: #1b242c; --muted: #5a6773; --line: #dcd6c8; --accent: #1f4e79; --warm: #b54708; }
* { box-sizing: border-box; }
body { margin: 0; font-family: Georgia, "Times New Roman", serif; background: var(--bg); color: var(--ink); line-height: 1.7; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 820px; margin: 0 auto; padding: 0 20px; }
header { background: var(--paper); border-bottom: 1px solid var(--line); }
.bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 16px; min-height: 62px; padding: 8px 0; }
.brand { display: flex; align-items: center; gap: 10px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-weight: 700; color: var(--ink); }
nav { display: flex; flex-wrap: wrap; gap: 10px 18px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 0.94rem; }
nav a { color: var(--muted); }
nav a.active { color: var(--accent); font-weight: 600; }
main { padding: 36px 0 60px; }
h1, h2, h3 { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; line-height: 1.25; }
h1 { margin: 0 0 12px; font-size: 2rem; }
.lead { color: var(--muted); font-size: 1.05rem; margin: 0 0 24px; }
.panel { background: var(--paper); border: 1px solid var(--line); border-radius: 10px; padding: 20px 22px; margin: 18px 0; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }
table { width: 100%; border-collapse: collapse; margin: 14px 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 0.94rem; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); }
th { color: var(--muted); font-size: 0.84rem; text-transform: uppercase; letter-spacing: 0.04em; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 16px; }
label { display: block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 0.84rem; color: var(--muted); margin-bottom: 4px; }
input, select { width: 100%; padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; font-size: 0.96rem; background: #fff; color: var(--ink); }
.metric { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 1rem; color: var(--warm); font-weight: 700; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9rem; }
pre { background: #f0ece3; padding: 14px; border-radius: 8px; overflow-x: auto; }
footer { border-top: 1px solid var(--line); padding: 22px 0; color: var(--muted); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 0.88rem; }
'''
    calc_js = '''(function () {
  function byId(id) { return document.getElementById(id); }
  function positive(value, min, max, fallback) {
    var num = Number(value);
    if (!Number.isFinite(num)) return fallback;
    return Math.min(max, Math.max(min, num));
  }
  function update() {
    var sr = positive(byId("sr").value, 8000, 384000, 48000);
    var bits = positive(byId("bits").value, 8, 32, 24);
    var ch = Math.round(positive(byId("ch").value, 1, 64, 2));
    var mins = positive(byId("mins").value, 0.1, 1440, 1);
    var bps = sr * bits * ch;
    var totalBytes = (bps / 8) * (mins * 60);
    var mb = totalBytes / (1024 * 1024);
    var nyquist = sr / 2000;
    var snr = (6.02 * bits + 1.76).toFixed(1);
    byId("out-kbps").textContent = (bps / 1000).toFixed(1) + " kbps";
    byId("out-size").textContent = mb.toFixed(2) + " MiB";
    byId("out-nyquist").textContent = nyquist.toFixed(2) + " kHz";
    byId("out-snr").textContent = bits === 32 ? "Floating-point (~1528 dB)" : snr + " dB";
  }
  ["sr", "bits", "ch", "mins"].forEach(function (id) {
    var el = byId(id);
    if (el) {
      el.addEventListener("input", update);
      el.addEventListener("change", update);
    }
  });
  if (byId("sr")) update();
})();
'''
    nav_items = [('/', 'Overview'), ('/rates/', 'Sample Rates'), ('/calculator/', 'PCM Calculator'),
                 ('/articles/resampling.html', 'Resampling'), ('/articles/dithering.html', 'Dithering')]

    def page(title, desc, active, body, script=''):
        nav_parts = []
        for href, label in nav_items:
            active_attr = ' class="active"' if href == active else ''
            nav_parts.append(f'<a href="{href}"{active_attr}>{label}</a>')
        nav = ''.join(nav_parts)
        return f'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <meta name="description" content="{desc}">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/site.css">
</head>
<body>
  <header>
    <div class="wrap bar">
      <a class="brand" href="/"><img src="/favicon.svg" alt="" width="24" height="24">{brand}</a>
      <nav>{nav}</nav>
    </div>
  </header>
  <main><div class="wrap">{body}</div></main>
  <footer><div class="wrap">{cdn_domain} — Digital signal conversion &amp; PCM reference notes.</div></footer>
{script}</body>
</html>
'''

    index_body = '''<h1>Digital Sampling &amp; PCM Reference</h1>
<p class="lead">Concise engineering tables, quantization math, and browser calculators for linear PCM recording, sample-rate conversion, and mastering delivery.</p>
<div class="grid">
  <div class="panel"><h3><a href="/rates/">Standard Sample Rates</a></h3><p>Comparison of 8 kHz to 192 kHz rates, Nyquist limits, and typical broadcast or studio targets.</p></div>
  <div class="panel"><h3><a href="/calculator/">PCM Size &amp; Bitrate Calculator</a></h3><p>Estimate uncompressed WAV file size, data rate, Nyquist frequency, and theoretical SQNR.</p></div>
  <div class="panel"><h3><a href="/articles/resampling.html">Polyphase Resampling</a></h3><p>How rational ratio conversion (44.1 ↔ 48 kHz) avoids passband droop and imaging artifacts.</p></div>
  <div class="panel"><h3><a href="/articles/dithering.html">TPDF Dithering</a></h3><p>Why triangular probability density noise decouples quantization error from low-level signals.</p></div>
</div>
<div class="panel">
  <h2>Nyquist-Shannon Quick Formula</h2>
  <p>A band-limited signal with highest frequency <code>f_max</code> is reconstructed without aliasing when sampled at <code>f_s &gt; 2 * f_max</code>. Practical converters add a transition band so anti-aliasing filters remain linear-phase or low-ripple below <code>f_s / 2</code>.</p>
</div>'''

    rates_body = '''<h1>Standard PCM Sample Rates</h1>
<p class="lead">Reference table of common linear PCM rates and their Nyquist cutoffs.</p>
<div class="panel">
  <table>
    <thead><tr><th>Sample Rate</th><th>Nyquist Limit</th><th>Stereo 24-bit Bitrate</th><th>Primary Use</th></tr></thead>
    <tbody>
      <tr><td>8,000 Hz</td><td>4.00 kHz</td><td>384 kbps</td><td>Narrowband voice / telephony</td></tr>
      <tr><td>16,000 Hz</td><td>8.00 kHz</td><td>768 kbps</td><td>Wideband speech &amp; ASR corpora</td></tr>
      <tr><td>44,100 Hz</td><td>22.05 kHz</td><td>2,116.8 kbps</td><td>Red Book CD &amp; consumer music delivery</td></tr>
      <tr><td>48,000 Hz</td><td>24.00 kHz</td><td>2,304.0 kbps</td><td>Video, broadcast, and modern streaming</td></tr>
      <tr><td>88,200 Hz</td><td>44.10 kHz</td><td>4,233.6 kbps</td><td>2x oversampling for 44.1 kHz masters</td></tr>
      <tr><td>96,000 Hz</td><td>48.00 kHz</td><td>4,608.0 kbps</td><td>Archival capture and nonlinear processing</td></tr>
      <tr><td>192,000 Hz</td><td>96.00 kHz</td><td>9,216.0 kbps</td><td>Ultrasonic measurement and sound design</td></tr>
    </tbody>
  </table>
</div>'''

    calc_body = '''<h1>Uncompressed PCM Calculator</h1>
<p class="lead">Compute linear PCM bitrate, file size, Nyquist cutoff, and ideal quantization floor directly in the browser.</p>
<div class="panel">
  <div class="fields">
    <div><label for="sr">Sample rate (Hz)</label><select id="sr"><option value="44100">44,100 Hz</option><option value="48000" selected>48,000 Hz</option><option value="88200">88,200 Hz</option><option value="96000">96,000 Hz</option><option value="192000">192,000 Hz</option></select></div>
    <div><label for="bits">Bit depth</label><select id="bits"><option value="16">16-bit int</option><option value="24" selected>24-bit int</option><option value="32">32-bit float</option></select></div>
    <div><label for="ch">Channels</label><input id="ch" type="number" min="1" max="64" value="2"></div>
    <div><label for="mins">Duration (min)</label><input id="mins" type="number" min="0.1" step="0.5" value="5"></div>
  </div>
  <table>
    <tbody>
      <tr><th>Bitrate</th><td id="out-kbps" class="metric">—</td></tr>
      <tr><th>Estimated Size</th><td id="out-size" class="metric">—</td></tr>
      <tr><th>Nyquist Frequency</th><td id="out-nyquist" class="metric">—</td></tr>
      <tr><th>Theoretical SQNR</th><td id="out-snr" class="metric">—</td></tr>
    </tbody>
  </table>
</div>'''

    resampling_body = '''<article class="panel">
  <h1>Polyphase Sample-Rate Conversion</h1>
  <p>Converting between 44.1 kHz and 48 kHz corresponds to the rational ratio <code>160 / 147</code>. Naive zero-stuffing followed by a direct FIR filter at <code>7.056 MHz</code> wastes 99% of multiply-accumulate operations on zero samples.</p>
  <p>A polyphase decomposition splits the prototype Kaiser-windowed sinc filter into <code>L = 160</code> sub-filters and evaluates only the single branch needed for each output timestamp.</p>
  <pre>output[m] = sum_k h[(m * M) mod L + k * L] * input[floor((m * M) / L) - k]</pre>
  <p>Choosing a stopband attenuation of at least 120 dB keeps imaging artifacts well below the noise floor of 24-bit studio converters.</p>
</article>'''

    dithering_body = '''<article class="panel">
  <h1>TPDF Dithering and Quantization Error</h1>
  <p>When truncating 32-bit float or 24-bit integer audio down to 16-bit PCM, deterministic rounding creates signal-correlated harmonic distortion that becomes audible during quiet reverb tails.</p>
  <p>Adding two independent uniform random variables in <code>[-0.5 LSB, +0.5 LSB]</code> yields a triangular probability density function (TPDF) in <code>[-1 LSB, +1 LSB]</code>. Both the mean and variance of the resulting error become independent of the input signal, trading correlated distortion for a smooth white noise floor roughly 3 dB higher than naive truncation.</p>
</article>'''

    robots, sitemap = site_crawl_files(cdn_domain, [href for href, _ in nav_items])

    return {
        'favicon.svg': CDN_LOGO_SVG + '\n',
        'robots.txt': robots,
        'sitemap.xml': sitemap,
        'assets/site.css': css,
        'assets/calc.js': calc_js,
        'index.html': page(f'{brand} — Digital Sampling &amp; PCM Reference', 'PCM sample rate tables and quantization calculators.', '/', index_body),
        'rates/index.html': page(f'Sample Rates — {brand}', 'Standard PCM sample rates and Nyquist limits.', '/rates/', rates_body),
        'calculator/index.html': page(f'PCM Calculator — {brand}', 'Uncompressed PCM bitrate and WAV size calculator.', '/calculator/', calc_body, script='  <script src="/assets/calc.js" defer></script>\n'),
        'articles/resampling.html': page(f'Polyphase Resampling — {brand}', 'Rational sample-rate conversion with polyphase FIR filters.', '/articles/resampling.html', resampling_body),
        'articles/dithering.html': page(f'TPDF Dithering — {brand}', 'Triangular dither and quantization noise decorrelation.', '/articles/dithering.html', dithering_body),
    }


def main():
    if sys.argv[1:2] == ['--remote']:
        remote_main(sys.argv[2:])
        return
    args = parse_args(sys.argv[1:])
    print(f'Deploy {VERSION}: VLESS/XHTTP/REALITY self-steal on {args.domain} (443), ACME (80), SSH ({args.ssh_port}).', flush=True)
    print('Make sure the DNS A-record points directly to the VM IP (DNS-only, no CDN proxy).', flush=True)
    print('If the private key has a passphrase, load it into ssh-agent before running.', flush=True)
    with tempfile.TemporaryDirectory(prefix='proxy-bootstrap-') as directory:
        remote = SSHRemote(args, directory)
        try:
            remote.bootstrap()
            handoff(remote)
            report = remote.result
        finally:
            remote.close()
    print('\nDeployment verified. Domain: ' + report['domain'])
    if report.get('cdn_domain'):
        endpoint = format_host_port(cdn_endpoint(report), 443)
        print(f"CDN fallback domain: {report['cdn_domain']} (endpoint: {endpoint}, path: {report.get('cdn_xhttp_path')})")
    print('Decoy site: ' + report['site_url'])
    print('Panel URL (HTTPS on 443): ' + report['panel_url'])
    print('Panel login: ' + report['panel_user'] + '\nPanel password: ' + report['panel_password'])
    print('Subscription URL (HTTPS on 443): ' + report['subscription_url'])
    print('\nLinux user sudo password: ' + str(report['sudo_password']))
    print('Passwords are also retained in /var/lib/proxy-bootstrap/state.json (root only).')
    print('Server management menu: sudo x-ui')
    if report.get('upstream_proxy_available'):
        print('\n' + proxy_setup_notice())


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        sys.exit(1)
