"""Run only in a disposable Linux container; never on an existing server."""
import copy
import importlib.util
import json
import os
import pathlib
import re
import secrets
import socket
import sqlite3
import struct
import subprocess
import tarfile
import time
import uuid

assert pathlib.Path('/.dockerenv').exists(), 'This check is container-only'
spec = importlib.util.spec_from_file_location('bootstrap', '/work/deploy_proxy.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
archive = pathlib.Path('/work/research/x-ui-linux-arm64.tar.gz')
m.verify_digest(archive.read_bytes(), m.ARCHIVE_HASHES['arm64'])
with tarfile.open(archive) as bundle:
    m.validate_archive(bundle.getmembers())
    bundle.extractall('/usr/local')
xray = '/usr/local/x-ui/bin/xray-linux-arm64'
os.chmod(xray, 0o755)
os.chmod('/usr/local/x-ui/x-ui', 0o755)
m.install_cli_menu()
menu = subprocess.run(['/usr/bin/x-ui'], input='0\n', text=True, capture_output=True, timeout=20,
                      env=dict(os.environ, XUI_MAIN_FOLDER='/usr/local/x-ui'))
assert menu.returncode == 0, menu.stderr
assert 'Exit' in menu.stdout and 'Restart' in menu.stdout, menu.stdout
print('PASS: real x-ui CLI menu opens and exits with option 0')

domain = 'node.example.com'
cert_dir = pathlib.Path('/tmp/test-certs')
cert_dir.mkdir(parents=True, exist_ok=True)
cert_path = cert_dir / 'fullchain.pem'
key_path = cert_dir / 'privkey.pem'
# Self-signed ECDSA cert mirrors Let's Encrypt P-256 size (<3500B) to verify no ML-DSA padding failure.
subprocess.run([
    'openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-keyout', str(key_path), '-out', str(cert_path), '-days', '1',
    '-subj', f'/CN={domain}', '-addext', f'subjectAltName=DNS:{domain}',
], check=True, capture_output=True)

state = dict(
    ui_port=2053, sub_port=2096, nginx_port=8443,
    domain=domain, public_host=domain, ipv6=m.ipv6_enabled(),
    panel_path='/integration/', sub_path='/subtestpath/', sub_json_path='/jsontestpath/',
    xhttp_path='/api/' + secrets.token_hex(4),
    panel_user='testadmin', panel_password=secrets.token_urlsafe(24),
    client_id=str(uuid.uuid4()), sub_id=secrets.token_hex(12),
    short_id=secrets.token_hex(8), spider_x='/integration',
    xray=xray, listen_ip='127.0.0.1',
    cert_path=str(cert_path), key_path=str(key_path),
    user='proxytest',
)
state.update(m.generate_profile_keys(xray))
m.STATE_DIR.mkdir(parents=True, exist_ok=True)
subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', '/tmp/testkey'], check=True)
state['ssh_public_key_line'] = pathlib.Path('/tmp/testkey.pub').read_text().strip()
m.provision_user(state)

# Deploy static site and start local nginx on 80 + 127.0.0.1:8443
m.deploy_static_site(state)
default_site = m.NGINX_SITES_ENABLED / 'default'
if default_site.exists() or default_site.is_symlink():
    default_site.unlink()
available = m.NGINX_SITES_AVAILABLE / domain
enabled = m.NGINX_SITES_ENABLED / domain
m.write_file(available, m.nginx_site_config(state), 0o644)
if enabled.exists() or enabled.is_symlink():
    enabled.unlink()
enabled.symlink_to(available)
subprocess.run(['nginx', '-t'], check=True)
nginx_proc = subprocess.Popen(['nginx', '-g', 'daemon off;'])

m.configure_database(state)
log = open('/tmp/panel.log', 'w')
process = subprocess.Popen(['/usr/local/x-ui/x-ui'], cwd='/usr/local/x-ui', stdout=log, stderr=log)
try:
    api = m.wait_panel(state)
    api.login(state)
    api.request('panel/api/inbounds/add', m.make_inbound(state))
    # Verify adding a second client succeeds via 3x-ui v3.6.0 API (regression test for int64 Client.tgId).
    second_client = {
        'client': {
            'id': str(uuid.uuid4()), 'email': 'secondary', 'enable': True, 'flow': '',
            'subId': secrets.token_hex(12), 'tgId': 0, 'comment': '',
            'limitIp': 0, 'totalGB': 0, 'expiryTime': 0, 'reset': 0,
        },
        'inboundIds': [1],
    }
    api.request('panel/api/clients/add', second_client)
    print('PASS: adding a second client to XHTTP-REALITY inbound succeeds (int64 tgId)')

    pending_template = m.register_pending_proxy(api, state)
    process.terminate()
    process.wait(timeout=15)
    process = subprocess.Popen(['/usr/local/x-ui/x-ui'], cwd='/usr/local/x-ui', stdout=log, stderr=log)
    api = m.wait_panel(state)
    api.login(state)
    with sqlite3.connect(m.DB_PATH) as database:
        stored = json.loads(database.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()[0])
    stored_youtube_rule, stored_ssh_rule, stored_direct_domain_rule, stored_proxy_rule = stored['routing']['rules'][-4:]
    assert stored_proxy_rule['enabled'] is False
    assert stored_direct_domain_rule['enabled'] is False
    assert stored_ssh_rule == {'type': 'field', 'network': 'tcp', 'port': '22',
                               'outboundTag': 'direct', 'enabled': True}
    assert stored_youtube_rule['enabled'] is True
    runtime = api.request('panel/api/server/getConfigJson')
    assert runtime['outbounds'][0]['tag'] == 'direct'
    assert not any(rule.get('outboundTag') == m.UPSTREAM_PROXY_TAG for rule in runtime['routing']['rules'])
    assert any(rule.get('outboundTag') == 'direct' and 'domain:googlevideo.com' in rule.get('domain', [])
               for rule in runtime['routing']['rules'])
    assert any(rule.get('outboundTag') == 'direct' and rule.get('network') == 'tcp' and rule.get('port') == '22'
               for rule in runtime['routing']['rules'])
    print('PASS: SOCKS placeholder, enabled YouTube/SSH direct rules, and disabled domain/proxy rules are stored; runtime keeps direct')

    vless_link = m.verify_deployment(state, insecure_tls=True)
    assert vless_link.startswith(f"vless://{state['client_id']}@{domain}:443?")
    listeners = subprocess.check_output(['ss', '-H', '-lnt'], text=True)
    for port in (2053, 2096, 8443):
        assert '127.0.0.1:' + str(port) in listeners
        assert '0.0.0.0:' + str(port) not in listeners
    pathlib.Path('/run/sshd').mkdir(exist_ok=True)
    pathlib.Path('/tmp/sshd.conf').write_text(m.final_ssh_config(2222))
    subprocess.run(['/usr/sbin/sshd', '-t', '-f', '/tmp/sshd.conf'], check=True)
    print('PASS: self-steal site/panel/sub on 443, XHTTP/REALITY self-test, loopback bindings, sshd syntax')

    ssh_log = open('/tmp/ssh.log', 'w')
    sshd = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', '/tmp/sshd.conf'], stdout=ssh_log, stderr=ssh_log)
    try:
        pathlib.Path('/tmp/controller').mkdir()
        remote = m.SSHRemote(m.parse_args(['root@localhost', '--domain', domain, '--identity', '/tmp/testkey', '--user', 'proxytest']), '/tmp/controller')
        pathlib.Path(remote.known_hosts).write_text('proxy-bootstrap-target ' + pathlib.Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text())
        remote.probe()
        print('PASS: new user, password-based sudo, independent key-only SSH probe with pinned host key')
    finally:
        sshd.terminate()
        sshd.wait(timeout=10)
        ssh_log.close()

    m.apply_firewall([22, 2222])
    m.apply_firewall([2222])
    subprocess.run(['nft', 'delete', 'table', 'inet', 'proxy_bootstrap'], check=True)
    subprocess.run(['nft', '-f', '/etc/proxy-bootstrap.nft'], check=True)
    rules = subprocess.check_output(['nft', '-j', 'list', 'ruleset'], text=True)
    assert 'proxy_bootstrap' in rules
    print('PASS: nftables transition, replacement and persistent rules load (80, 443, SSH)')

    outbound = {
        'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': 443,
            'users': [{'id': state['client_id'], 'encryption': state['vless_encryption']}]}]},
        'streamSettings': {'network': 'xhttp', 'security': 'reality',
            'xhttpSettings': {'path': state['xhttp_path'], 'mode': 'auto'},
            'realitySettings': {'serverName': domain, 'password': state['reality_public_key'],
                'fingerprint': 'chrome', 'shortId': state['short_id']}}}
    config = {'inbounds': [{'listen': '127.0.0.1', 'port': 10808,
               'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True}}], 'outbounds': [outbound]}
    pathlib.Path('/tmp/client.json').write_text(json.dumps(config))
    with open('/tmp/client.log', 'w') as client_log:
        client = subprocess.Popen([xray, 'run', '-config', '/tmp/client.json'], stdout=client_log, stderr=client_log)
        try:
            time.sleep(2)
            if client.poll() is not None:
                print(pathlib.Path('/tmp/client.log').read_text())
                raise RuntimeError('Test Xray client exited before opening SOCKS listener')
            response = subprocess.check_output(['curl', '--noproxy', '', '-fsS', '--max-time', '40',
                '--socks5-hostname', '127.0.0.1:10808', 'https://example.com'], text=True)
            assert 'Example Domain' in response
            print('PASS: real HTTPS through VLESS encryption + XHTTP + REALITY self-steal')

            def request_https(url='https://example.com'):
                return subprocess.run(['curl', '--noproxy', '', '--socks5-hostname', '127.0.0.1:10808',
                    '--fail', '--silent', '--show-error', '--max-time', '12', '-o', '/dev/null', '-w', '%{http_code}', url],
                    capture_output=True, text=True)

            def read_exact(connection, length):
                data = b''
                while len(data) < length:
                    block = connection.recv(length - len(data))
                    if not block:
                        raise RuntimeError('SOCKS connection closed')
                    data += block
                return data

            def query_dns_udp():
                with socket.create_connection(('127.0.0.1', 10808), timeout=3) as control:
                    control.settimeout(3)
                    control.sendall(b'\x05\x01\x00')
                    assert read_exact(control, 2) == b'\x05\x00'
                    control.sendall(b'\x05\x03\x00\x01' + b'\x00' * 6)
                    response = read_exact(control, 4)
                    assert response[1] == 0 and response[3] == 1
                    address = socket.inet_ntoa(read_exact(control, 4))
                    port = struct.unpack('!H', read_exact(control, 2))[0]
                    if address == '0.0.0.0':
                        address = '127.0.0.1'
                    query_id = secrets.randbelow(65536)
                    query = struct.pack('!6H', query_id, 0x0100, 1, 0, 0, 0)
                    query += b'\x07example\x03com\x00' + struct.pack('!HH', 1, 1)
                    header = b'\x00\x00\x00\x01' + socket.inet_aton('1.1.1.1') + struct.pack('!H', 53)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                        udp.settimeout(5)
                        udp.sendto(header + query, (address, port))
                        reply, _ = udp.recvfrom(4096)
                    assert reply[:4] == b'\x00\x00\x00\x01'
                    response_id, flags, _, answers, _, _ = struct.unpack('!6H', reply[10:22])
                    assert response_id == query_id and flags & 0x8000 and flags & 15 == 0 and answers > 0

            def apply_template(template):
                api.request('panel/api/xray/update', {'xraySetting': json.dumps(template)}, form=True)

            template = copy.deepcopy(pending_template)
            youtube_rule, _ssh_rule, direct_domain_rule, proxy_rule = template['routing']['rules'][-4:]
            proxy = next(o for o in template['outbounds'] if o['tag'] == m.UPSTREAM_PROXY_TAG)
            proxy['settings']['servers'][0].update(address='127.0.0.1', port=10809)
            credentials = proxy['settings']['servers'][0]['users'][0]
            upstream_config = {'log': {'loglevel': 'warning', 'access': 'none'},
                'inbounds': [{'listen': '127.0.0.1', 'port': 10809, 'protocol': 'socks',
                              'settings': {'auth': 'password', 'accounts': [credentials], 'udp': True}}],
                'outbounds': [{'protocol': 'freedom'}]}
            pathlib.Path('/tmp/upstream.json').write_text(json.dumps(upstream_config))
            with open('/tmp/upstream.log', 'w') as upstream_log:
                upstream = subprocess.Popen([xray, 'run', '-config', '/tmp/upstream.json'], stdout=upstream_log, stderr=upstream_log)
                try:
                    time.sleep(0.5)
                    proxy_rule['enabled'] = True
                    apply_template(template)
                    assert request_https().returncode == 0
                    query_dns_udp()
                    print('PASS: enabling proxy rule routes VLESS TCP and UDP through authenticated SOCKS')

                    upstream.terminate()
                    upstream.wait(timeout=10)
                    assert request_https().returncode != 0
                    try:
                        query_dns_udp()
                    except (OSError, RuntimeError):
                        pass
                    else:
                        raise AssertionError('UDP escaped to direct while the enabled proxy was down')
                    direct = subprocess.run(['curl', '--noproxy', '*', '--fail', '--silent', '--max-time', '12',
                        '-o', '/dev/null', 'https://example.com'])
                    assert direct.returncode == 0
                    print('PASS: unavailable enabled proxy blocks TCP/UDP despite healthy direct connectivity')

                    youtube_image = 'https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg'
                    assert request_https(youtube_image).returncode == 0
                    youtube_rule['enabled'] = False
                    apply_template(template)
                    assert request_https(youtube_image).returncode != 0
                    youtube_rule['enabled'] = True
                    apply_template(template)
                    assert request_https(youtube_image).returncode == 0
                    print('PASS: YouTube subdomains use the enabled direct rule while SOCKS is down; disabling it blocks them')

                    direct_domain_rule.update(enabled=True, domain=['full:example.com'])
                    apply_template(template)
                    assert request_https().returncode == 0
                    assert request_https('https://api.ipify.org').returncode != 0
                    print('PASS: explicit direct-domain exception works; other domains stay blocked with proxy down')

                    proxy_rule['enabled'] = False
                    direct_domain_rule['enabled'] = False
                    apply_template(template)
                    assert request_https().returncode == 0
                    query_dns_udp()
                    print('PASS: explicitly disabling the proxy rule restores direct TCP/UDP')
                finally:
                    if upstream.poll() is None:
                        upstream.terminate()
                        upstream.wait(timeout=10)
        finally:
            client.terminate()
            client.wait(timeout=10)
except subprocess.CalledProcessError as error:
    details = str(error.stdout or '') + str(error.stderr or '')
    print(re.sub(r'[A-Za-z0-9_+/=-]{32,}', '<test-key>', details))
    raise
except RuntimeError:
    log.flush()
    print('RECENT TEST PANEL LOG:')
    print(re.sub(r'[A-Za-z0-9_+/=-]{32,}', '<test-key>', '\n'.join(pathlib.Path('/tmp/panel.log').read_text().splitlines()[-35:])))
    raise
finally:
    process.terminate()
    process.wait(timeout=15)
    nginx_proc.terminate()
    nginx_proc.wait(timeout=10)
    log.close()
