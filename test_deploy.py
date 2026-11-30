import ast
import contextlib
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import pwd
import subprocess
import tarfile
import tempfile
import types
import unittest
import urllib.parse
from unittest import mock

ROOT = pathlib.Path(__file__).parent
SCRIPT = ROOT / 'deploy-proxy.sh'
PYTHON_SCRIPT = ROOT / 'deploy_proxy.py'
INTEGRATION_SCRIPT = ROOT / 'integration_check.py'


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), 'wrapper script is missing')
        self.assertTrue(PYTHON_SCRIPT.is_file(), 'deploy_proxy.py is not implemented')
        spec = importlib.util.spec_from_file_location('proxy_deploy', PYTHON_SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def options(self, *extra):
        return self.module.parse_args(['root@example.com', '--domain', 'node.example.com', *extra])

    def assert_parse_fails(self, argv):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.module.parse_args(argv)

    def test_help_does_not_connect(self):
        for cmd in (['bash', str(SCRIPT), '--help'], ['python3', str(PYTHON_SCRIPT), '--help']):
            with self.subTest(cmd=cmd):
                result = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                self.assertIn('--domain', result.stdout)
                self.assertIn('--cdn-domain', result.stdout)
                self.assertIn('--cdn-address', result.stdout)
                self.assertIn('--cdn-port', result.stdout)
                self.assertIn('--email', result.stdout)
                self.assertIn('--nginx-port', result.stdout)

    def test_rejects_invalid_options_before_connecting(self):
        self.assert_parse_fails(['root@example.com'])
        invalid_flags = [
            ('--ssh-port', '22'), ('--ssh-port', '80'), ('--ssh-port', '443'),
            ('--ssh-port', '11111'), ('--ssh-port', '62789'), ('--ssh-port', '65536'),
            ('--ui-port', '22'), ('--ui-port', '443'), ('--ui-port', '2222'),
            ('--ui-port', '11111'), ('--ui-port', '62789'), ('--ui-port', '65536'),
            ('--ui-port', '2096', '--sub-port', '2096'),
            ('--nginx-port', '80'), ('--nginx-port', '443'), ('--nginx-port', '2053'),
            ('--nginx-port', '11111'), ('--nginx-port', '62789'), ('--nginx-port', '65536'),
            ('--cdn-port', '80'), ('--cdn-port', '443'),
            ('--cdn-domain', 'cdn.example.com', '--cdn-port', '8443'),
            ('--cdn-port', '11111'), ('--cdn-port', '62789'), ('--cdn-port', '65536'),
            ('--cdn-domain', 'node.example.com'),
            ('--cdn-domain', '192.0.2.1'),
            ('--cdn-address', '203.0.113.10'),
            ('--cdn-domain', 'cdn.example.com', '--cdn-address', 'bad..example.com'),
            ('--local-ui-port', '2054'), ('--local-sub-port', '2097'),
            ('--reality-site', 'example.com'),
            ('--user', 'root'), ('--user', 'a;id'),
            ('--email', 'not-an-email'),
            ('--public-host', 'bad..example.com'),
            ('--public-host', 'a' * 254),
            ('--name', 'a b'),
        ]
        for extra in invalid_flags:
            with self.subTest(extra=extra):
                self.assert_parse_fails(['root@example.com', '--domain', 'node.example.com', *extra])
        for bad_domain in ['192.0.2.1', 'a;id.example.com', 'localhost', '-bad.example.com', 'a' * 250 + '.com']:
            with self.subTest(domain=bad_domain):
                self.assert_parse_fails(['root@example.com', '--domain', bad_domain])

    def test_accepts_punycode_domain_and_ipv6_public_host(self):
        parsed = self.module.parse_args([
            'root@example.com', '--domain', 'sub.xn--p1ai', '--public-host', '2001:db8::1',
            '--cdn-domain', 'cdn.xn--p1ai', '--cdn-address', '203.0.113.10',
        ])
        self.assertEqual(parsed.domain, 'sub.xn--p1ai')
        self.assertEqual(parsed.public_host, '2001:db8::1')
        self.assertEqual(parsed.cdn_domain, 'cdn.xn--p1ai')
        self.assertEqual(parsed.cdn_address, '203.0.113.10')

    def test_default_ports_and_domain_normalization(self):
        cases = [
            (['root@example.com', '--domain', 'Node.Example.COM.'], 'proxy', 2053, 'node.example.com'),
            (['vps', '--domain', 'app.example.org'], 'vps', 2053, 'app.example.org'),
            (['deploy@vps', '--domain', 'app.example.org', '--ui-port', '2054'], 'vps', 2054, 'app.example.org'),
            (['vps', '--domain', 'app.example.org', '--name', 'custom'], 'custom', 2053, 'app.example.org'),
        ]
        for arguments, name, ui_port, domain in cases:
            with self.subTest(arguments=arguments):
                parsed = self.module.parse_args(arguments)
                self.assertEqual((parsed.ssh_port, parsed.ui_port, parsed.sub_port, parsed.nginx_port),
                                 (2222, ui_port, 2096, 8443))
                self.assertEqual(parsed.name, name)
                self.assertEqual(parsed.domain, domain)

    def test_main_prints_subscription_url_without_vless_link_or_tunnel_aliases(self):
        fake_report = {
            'domain': 'node.example.com',
            'site_url': 'https://node.example.com/',
            'panel_url': 'https://node.example.com/panelpath/',
            'panel_path': '/panelpath/',
            'panel_user': 'admin',
            'panel_password': 'secret-panel-password',
            'subscription_url': 'https://node.example.com/subpath/sub123',
            'subscription_json_url': 'https://node.example.com/jsonpath/sub123',
            'vless_link': 'vless://should-not-be-printed@node.example.com:443?type=xhttp',
            'sudo_password': 'secret-sudo-password',
            'upstream_proxy_available': False,
        }
        fake_remote = mock.Mock()
        fake_remote.result = fake_report
        out = io.StringIO()
        with mock.patch.object(self.module.sys, 'argv', ['deploy-proxy.sh', 'root@example.com', '--domain', 'node.example.com']), \
             mock.patch.object(self.module, 'SSHRemote', return_value=fake_remote), \
             mock.patch.object(self.module, 'handoff'), \
             contextlib.redirect_stdout(out):
            self.module.main()
        rendered = out.getvalue()
        self.assertIn('Subscription URL (HTTPS on 443): https://node.example.com/subpath/sub123', rendered)
        self.assertIn('Panel URL (HTTPS on 443): https://node.example.com/panelpath/', rendered)
        self.assertNotIn('vless://', rendered)
        self.assertNotIn('Direct VLESS link', rendered)
        self.assertNotIn('alias tun-', rendered)
        self.assertFalse(hasattr(self.module, 'shell_aliases'))
        self.assertFalse(hasattr(self.module, 'local_panel_url'))

    def test_panel_settings_bind_loopback_and_expose_hidden_https_subscriptions(self):
        settings = self.module.panel_settings(dict(
            ui_port=2053, sub_port=2096, domain='node.example.com',
            panel_path='/panelpath/', sub_path='/subsecret/', sub_json_path='/jsonsecret/',
        ))
        self.assertEqual(settings['webListen'], '127.0.0.1')
        self.assertEqual(settings['subListen'], '127.0.0.1')
        self.assertEqual(settings['subEnable'], 'true')
        self.assertEqual(settings['subDomain'], 'node.example.com')
        self.assertEqual(settings['webPort'], '2053')
        self.assertEqual(settings['subPort'], '2096')
        self.assertEqual(settings['webCertFile'], '')
        self.assertEqual(settings['webKeyFile'], '')
        self.assertEqual(settings['subCertFile'], '')
        self.assertEqual(settings['subKeyFile'], '')
        self.assertEqual(settings['subPath'], '/subsecret/')
        self.assertEqual(settings['subJsonPath'], '/jsonsecret/')
        self.assertEqual(settings['subURI'], 'https://node.example.com/subsecret/')
        self.assertEqual(settings['subJsonURI'], 'https://node.example.com/jsonsecret/')

    def test_nginx_configs_handle_acme_self_steal_forwarded_host_and_ipv6(self):
        state = dict(domain='node.example.com', nginx_port=8443, ui_port=2053, sub_port=2096,
                     panel_path='/panelpath/', sub_path='/subsecret/', sub_json_path='/jsonsecret/',
                     ipv6=True)
        http_cfg = self.module.nginx_http_config(state)
        self.assertIn('listen 80;', http_cfg)
        self.assertIn('listen [::]:80;', http_cfg)
        self.assertIn('server_name node.example.com;', http_cfg)
        self.assertIn('/.well-known/acme-challenge/', http_cfg)
        self.assertIn('return 301 https://$host$request_uri;', http_cfg)

        ipv4_only_cfg = self.module.nginx_http_config(dict(state, ipv6=False))
        self.assertNotIn('[::]:80', ipv4_only_cfg)

        full_cfg = self.module.nginx_site_config(state)
        self.assertIn('listen 80;', full_cfg)
        self.assertIn('listen 127.0.0.1:8443 ssl http2;', full_cfg)
        self.assertIn('port_in_redirect off;', full_cfg)
        self.assertIn('ssl_protocols TLSv1.2 TLSv1.3;', full_cfg)
        self.assertIn('ssl_session_tickets off;', full_cfg)
        self.assertIn('/etc/letsencrypt/live/node.example.com/fullchain.pem;', full_cfg)
        self.assertIn('/etc/letsencrypt/live/node.example.com/privkey.pem;', full_cfg)
        self.assertIn('location /panelpath/', full_cfg)
        self.assertIn('proxy_pass http://127.0.0.1:2053/panelpath/;', full_cfg)
        self.assertIn('proxy_set_header X-Forwarded-Host $http_host;', full_cfg)
        self.assertEqual(full_cfg.count('proxy_set_header X-Forwarded-Host $http_host;'), 3)
        self.assertIn('Upgrade $http_upgrade;', full_cfg)
        self.assertIn('location /subsecret/', full_cfg)
        self.assertIn('proxy_pass http://127.0.0.1:2096/subsecret/;', full_cfg)
        self.assertIn('location /jsonsecret/', full_cfg)
        self.assertIn('proxy_pass http://127.0.0.1:2096/jsonsecret/;', full_cfg)

    def test_certbot_command_handles_optional_email_and_cdn_domain(self):
        cmd_with_email = self.module.certbot_command('node.example.com', 'ops@example.com')
        self.assertIn('--webroot', cmd_with_email)
        self.assertIn('/var/www/site', cmd_with_email)
        self.assertIn('node.example.com', cmd_with_email)
        self.assertIn('--email', cmd_with_email)
        self.assertIn('ops@example.com', cmd_with_email)
        self.assertNotIn('--register-unsafely-without-email', cmd_with_email)

        cmd_no_email = self.module.certbot_command('node.example.com', None)
        self.assertIn('--register-unsafely-without-email', cmd_no_email)
        self.assertNotIn('--email', cmd_no_email)

        cmd_with_cdn = self.module.certbot_command('node.example.com', 'ops@example.com', 'cdn.example.com')
        self.assertEqual(cmd_with_cdn.count('-d'), 2)
        self.assertIn('node.example.com', cmd_with_cdn)
        self.assertIn('cdn.example.com', cmd_with_cdn)

    def test_cdn_nginx_config_isolates_panel_from_cdn_domain(self):
        state = dict(
            domain='node.example.com', cdn_domain='cdn.example.com',
            nginx_port=8443, ui_port=2053, sub_port=2096, cdn_port=10086,
            panel_path='/panelpath/', sub_path='/subsecret/', sub_json_path='/jsonsecret/',
            cdn_xhttp_path='/cdn/1234abcd', ipv6=True,
        )
        http_cfg = self.module.nginx_http_config(state)
        self.assertIn('server_name node.example.com cdn.example.com;', http_cfg)

        full_cfg = self.module.nginx_site_config(state)
        main_https, cdn_https = full_cfg.split('server_name cdn.example.com;', 1)
        self.assertIn('server_name node.example.com;', main_https)
        self.assertIn('root /var/www/site;', main_https)
        self.assertIn('location /panelpath/', main_https)
        self.assertNotIn('location /cdn/1234abcd', main_https)
        self.assertIn('root /var/www/site-cdn;', cdn_https)
        self.assertIn('location /.well-known/acme-challenge/', cdn_https)
        self.assertNotIn('/panelpath/', cdn_https)
        self.assertNotIn('/subsecret/', cdn_https)
        self.assertIn('location /cdn/1234abcd {', cdn_https)
        self.assertIn('proxy_request_buffering off;', cdn_https)
        self.assertIn('proxy_buffering off;', cdn_https)
        self.assertIn('client_max_body_size 0;', cdn_https)
        self.assertIn('proxy_pass http://127.0.0.1:10086;', cdn_https)

    def test_cdn_inbound_and_host_configure_xhttp_packet_up_and_vless_encryption(self):
        state = dict(
            cdn_domain='cdn.example.com', cdn_address='203.0.113.10',
            cdn_port=10086, cdn_xhttp_path='/cdn/1234abcd',
            cdn_vless_decryption='mlkem768x25519plus.native.600s.' + 'C' * 43,
            cdn_vless_encryption='mlkem768x25519plus.native.0rtt.' + 'D' * 43,
        )
        inbound = self.module.make_cdn_inbound(state)
        self.assertEqual(inbound['listen'], '127.0.0.1')
        self.assertEqual(inbound['port'], 10086)
        self.assertEqual(inbound['protocol'], 'vless')
        stream = json.loads(inbound['streamSettings'])
        self.assertEqual((stream['network'], stream['security']), ('xhttp', 'none'))
        self.assertEqual(stream['xhttpSettings']['path'], '/cdn/1234abcd')
        self.assertEqual(stream['xhttpSettings']['mode'], 'packet-up')
        self.assertEqual(stream['xhttpSettings']['host'], 'cdn.example.com')
        self.assertEqual(
            stream['xhttpSettings']['xmux'],
            {'hKeepAlivePeriod': 10, 'hMaxRequestTimes': '600-900'},
        )
        self.assertEqual(stream['externalProxy'], [])
        settings = json.loads(inbound['settings'])
        self.assertEqual(settings['clients'], [])
        self.assertEqual(settings['decryption'], state['cdn_vless_decryption'])
        self.assertEqual(settings['encryption'], state['cdn_vless_encryption'])

        host_group = self.module.make_cdn_host(state, 4)
        self.assertEqual(host_group, {
            'inboundIds': [4],
            'hosts': ['203.0.113.10'],
            'remark': 'VLESS XHTTP CDN',
            'port': 443,
            'security': 'tls',
            'sni': 'cdn.example.com',
            'hostHeader': 'cdn.example.com',
            'fingerprint': 'chrome',
            'alpn': ['h2', 'http/1.1'],
        })
        host_default = self.module.make_cdn_host(dict(state, cdn_address=None), 4)
        self.assertEqual(host_default['hosts'], ['cdn.example.com'])
        self.assertEqual(self.module.format_host_port('2001:db8::1', 443), '[2001:db8::1]:443')
        self.assertEqual(self.module.format_host_port('203.0.113.10', 443), '203.0.113.10:443')

    def test_install_panel_attaches_primary_client_and_registers_native_cdn_host(self):
        state = dict(
            domain='node.example.com', public_host='node.example.com', listen_ip='10.0.0.8',
            cdn_domain='cdn.example.com', cdn_address='203.0.113.10',
            ui_port=2053, sub_port=2096, nginx_port=8443, cdn_port=10086,
            panel_path='/panel/', sub_path='/sub/', sub_json_path='/json/',
            xhttp_path='/api/abcd1234', cdn_xhttp_path='/cdn/5678ef90',
            client_id='uuid-main', sub_id='sub-id', short_id='0123456789abcdef', spider_x='/spx',
        )
        fake_keys = dict(
            reality_private_key='A' * 43, reality_public_key='B' * 43,
            vless_decryption='dec-main', vless_encryption='enc-main',
            cdn_vless_decryption='dec-cdn', cdn_vless_encryption='enc-cdn',
        )
        api = mock.Mock()
        api.request.side_effect = [{'id': 1}, {'id': 2}, None, [{'id': 1}]]
        with mock.patch.object(self.module, 'install_archive', return_value='/usr/local/x-ui/bin/xray'), \
             mock.patch.object(self.module, 'generate_profile_keys', return_value=fake_keys) as gen_keys, \
             mock.patch.object(self.module, 'save_state'), \
             mock.patch.object(self.module, 'configure_database'), \
             mock.patch.object(self.module, 'write_file'), \
             mock.patch.object(self.module, 'run'), \
             mock.patch.object(self.module, 'wait_panel', return_value=api), \
             mock.patch.object(self.module, 'register_pending_proxy'), \
             mock.patch.object(self.module, 'verify_deployment', return_value='vless://ok'):
            self.module.install_panel(state)
        gen_keys.assert_called_once_with('/usr/local/x-ui/bin/xray', include_cdn=True)
        paths = [call.args[0] for call in api.request.call_args_list]
        self.assertEqual(paths, [
            'panel/api/inbounds/add',
            'panel/api/inbounds/add',
            'panel/api/clients/primary/attach',
            'panel/api/hosts/add',
        ])
        self.assertEqual(api.request.call_args_list[2].args[1], {'inboundIds': [2]})
        self.assertEqual(api.request.call_args_list[3].args[1]['hosts'], ['203.0.113.10'])
        self.assertEqual(api.request.call_args_list[3].args[1]['inboundIds'], [2])

    def test_remote_prepare_is_backwards_compatible_with_pre_cdn_state(self):
        with tempfile.TemporaryDirectory() as directory:
            self.module.STATE_DIR = pathlib.Path(directory)
            legacy_state = dict(
                phase='complete', user='deploy', ssh_port=2222, ui_port=2053,
                sub_port=2096, nginx_port=8443, domain='node.example.com',
                public_host='node.example.com',
            )
            (self.module.STATE_DIR / 'state.json').write_text(json.dumps(legacy_state))
            options = dict(legacy_state, cdn_domain=None, cdn_address=None, cdn_port=10086)
            with mock.patch.object(self.module, 'verify_deployment', return_value='vless://ok'), \
                 mock.patch.object(self.module, 'save_state'), \
                 mock.patch.object(self.module, 'install_cli_menu'):
                self.module.remote_prepare(options)

            cdn_state = dict(legacy_state, cdn_domain='cdn.example.com', cdn_address=None, cdn_port=10086)
            (self.module.STATE_DIR / 'state.json').write_text(json.dumps(cdn_state))
            explicit_default = dict(cdn_state, cdn_address='cdn.example.com')
            with mock.patch.object(self.module, 'verify_deployment', return_value='vless://ok'), \
                 mock.patch.object(self.module, 'save_state'), \
                 mock.patch.object(self.module, 'install_cli_menu'):
                self.module.remote_prepare(explicit_default)

    def test_subscription_validates_both_reality_and_cdn_links_when_cdn_enabled(self):
        state = dict(
            public_host='node.example.com', domain='node.example.com',
            cdn_domain='cdn.example.com', cdn_address='203.0.113.10',
            client_id='uuid-main',
            reality_public_key='B' * 43, short_id='0123456789abcdef',
            xhttp_path='/api/abcd1234', cdn_xhttp_path='/cdn/5678ef90',
            vless_encryption='mlkem768x25519plus.native.0rtt.' + 'E' * 43,
            cdn_vless_encryption='mlkem768x25519plus.native.0rtt.' + 'F' * 43,
        )
        reality_link = 'vless://uuid-main@node.example.com:443?' + urllib.parse.urlencode(dict(
            type='xhttp', security='reality', path='/api/abcd1234', mode='auto',
            sni='node.example.com', sid=state['short_id'], pbk=state['reality_public_key'],
            encryption=state['vless_encryption'],
        ))
        cdn_link = 'vless://uuid-main@203.0.113.10:443?' + urllib.parse.urlencode(dict(
            type='xhttp', security='tls', path='/cdn/5678ef90', mode='packet-up',
            sni='cdn.example.com', host='cdn.example.com', fp='chrome',
            alpn='h2,http/1.1', encryption=state['cdn_vless_encryption'],
        ))
        self.module.validate_subscription(reality_link + '\n' + cdn_link, state)
        ipv6_state = dict(state, cdn_address='2001:db8::1')
        ipv6_cdn_link = cdn_link.replace('@203.0.113.10:443', '@[2001:db8::1]:443')
        self.module.validate_subscription(reality_link + '\n' + ipv6_cdn_link, ipv6_state)
        with self.assertRaises(RuntimeError):
            self.module.validate_subscription(reality_link, state)

    def assert_no_proxy_leaks(self, files):
        for rel_path, content in files.items():
            lowered = content.lower()
            for forbidden in ['vless', 'xray', '3x-ui', 'reality', 'proxy-bootstrap']:
                self.assertNotIn(forbidden, lowered, f'{forbidden} leaked in {rel_path}')

    def test_static_site_files_render_domain_cleanly_without_proxy_leaks(self):
        files = self.module.static_site_files('studio.example.org')
        expected_paths = {
            'index.html', 'favicon.svg', 'robots.txt', 'sitemap.xml',
            'assets/style.css', 'assets/tools.js',
            'notes/index.html', 'notes/wavetable-aliasing.html',
            'notes/small-room-modes.html', 'notes/delay-time-math.html',
            'tools/index.html', 'about/index.html',
        }
        self.assertTrue(expected_paths.issubset(files.keys()))
        self.assertIn('https://studio.example.org/sitemap.xml', files['robots.txt'])
        self.assertIn('https://studio.example.org/tools/', files['sitemap.xml'])
        self.assert_no_proxy_leaks(files)

    def test_cdn_static_site_files_provide_distinct_pages_without_proxy_leaks(self):
        main_files = self.module.static_site_files('studio.example.org')
        cdn_files = self.module.cdn_static_site_files('cdn.example.org')
        expected_paths = {
            'index.html', 'favicon.svg', 'robots.txt', 'sitemap.xml',
            'assets/site.css', 'assets/calc.js',
            'rates/index.html', 'calculator/index.html',
            'articles/resampling.html', 'articles/dithering.html',
        }
        self.assertTrue(expected_paths.issubset(cdn_files.keys()))
        self.assertNotEqual(cdn_files['index.html'], main_files['index.html'])
        self.assertIn('https://cdn.example.org/sitemap.xml', cdn_files['robots.txt'])
        self.assertIn('https://cdn.example.org/calculator/', cdn_files['sitemap.xml'])
        self.assert_no_proxy_leaks(cdn_files)

    def test_deploy_static_site_keeps_root_ownership_and_world_read_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            self.module.SITE_DIR = pathlib.Path(directory) / 'site'
            self.module.CDN_SITE_DIR = pathlib.Path(directory) / 'site-cdn'
            with mock.patch.object(self.module.os, 'chown') as chown_mock:
                self.module.deploy_static_site({'domain': 'node.example.com'})
            chown_mock.assert_not_called()
            self.assertEqual(self.module.SITE_DIR.stat().st_mode & 0o777, 0o755)
            self.assertEqual((self.module.SITE_DIR / 'index.html').stat().st_mode & 0o777, 0o644)
            self.assertFalse(self.module.CDN_SITE_DIR.exists())

            with mock.patch.object(self.module.os, 'chown') as chown_mock:
                self.module.deploy_static_site({'domain': 'node.example.com', 'cdn_domain': 'cdn.example.com'})
            chown_mock.assert_not_called()
            self.assertEqual(self.module.CDN_SITE_DIR.stat().st_mode & 0o777, 0o755)
            self.assertEqual((self.module.CDN_SITE_DIR / 'calculator/index.html').stat().st_mode & 0o777, 0o644)

    def test_remote_main_uses_world_readable_umask_so_certbot_webroot_works(self):
        source = PYTHON_SCRIPT.read_text()
        self.assertNotIn('os.umask(0o077)', source)
        self.assertIn('os.umask(0o022)', source)

    def test_preflight_rejects_old_ssh_port_colliding_with_service_ports(self):
        base = dict(user='newuser', old_port=443, ssh_port=2222, ui_port=2053, sub_port=2096, nginx_port=8443)
        with mock.patch.object(self.module, 'require_new_user'), \
             mock.patch.object(self.module.pathlib.Path, 'exists', return_value=True), \
             mock.patch.object(self.module.pathlib.Path, 'read_text', return_value='ID=ubuntu\n'), \
             mock.patch.object(self.module, 'XUI_DIR', pathlib.Path('/nonexistent-xui')), \
             mock.patch.object(self.module, 'DB_PATH', pathlib.Path('/nonexistent-db')), \
             mock.patch.object(self.module.shutil, 'which', return_value=None):
            with self.assertRaises(RuntimeError):
                self.module.preflight(base)

    def test_proxy_placeholder_uses_documentation_ip_and_random_credentials(self):
        placeholder = self.module.make_proxy_placeholder()
        self.assertEqual(placeholder['tag'], 'upstream-proxy')
        self.assertEqual(placeholder['protocol'], 'socks')
        server = placeholder['settings']['servers'][0]
        address = ipaddress.ip_address(server['address'])
        self.assertTrue(any(address in ipaddress.ip_network(net) for net in
                            ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24']))
        self.assertTrue(1024 <= server['port'] <= 65535)
        self.assertTrue(server['users'][0]['user'].startswith('CHANGE_ME_'))
        self.assertTrue(server['users'][0]['pass'].startswith('CHANGE_ME_'))
        self.assertNotIn('enabled', placeholder)

    def test_proxy_template_routes_youtube_and_ssh_direct_before_optional_proxy_rules(self):
        original = {'log': {'loglevel': 'warning'},
                    'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}, {'tag': 'blocked', 'protocol': 'blackhole'}],
                    'routing': {'domainStrategy': 'AsIs', 'rules': [
                        {'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'},
                        {'type': 'field', 'ip': ['geoip:private'], 'outboundTag': 'blocked'},
                        {'type': 'field', 'protocol': ['bittorrent'], 'outboundTag': 'blocked'}]}}
        saved = json.dumps(original)
        placeholder = self.module.make_proxy_placeholder()
        result = self.module.add_pending_proxy(original, placeholder)
        self.assertEqual(json.dumps(original), saved)
        self.assertEqual(result['outbounds'][:-1], original['outbounds'])
        self.assertEqual(result['outbounds'][-1], placeholder)
        self.assertEqual(result['routing']['rules'][:-4], original['routing']['rules'])
        self.assertEqual(result['routing']['rules'][-4], {'type': 'field',
            'domain': ['domain:youtube.com', 'domain:youtu.be', 'domain:googlevideo.com',
                       'domain:ytimg.com', 'domain:youtube-nocookie.com',
                       'domain:youtubei.googleapis.com', 'domain:youtube.googleapis.com',
                       'domain:youtubeembeddedplayer.googleapis.com', 'domain:ggpht.com',
                       'full:yt3.googleusercontent.com'],
            'outboundTag': 'direct', 'enabled': True})
        self.assertEqual(result['routing']['rules'][-3], {'type': 'field',
            'network': 'tcp', 'port': '22', 'outboundTag': 'direct', 'enabled': True})
        self.assertEqual(result['routing']['rules'][-2], {'type': 'field',
            'domain': ['full:replace-me.invalid'], 'outboundTag': 'direct', 'enabled': False})
        self.assertEqual(result['routing']['rules'][-1], {'type': 'field', 'network': 'tcp,udp',
            'outboundTag': 'upstream-proxy', 'enabled': False})
        self.assertEqual(result['log'], original['log'])
        with self.assertRaises(ValueError):
            self.module.add_pending_proxy(result, placeholder)

    def test_proxy_setup_notice_distinguishes_disabled_direct_and_proxy_failure(self):
        notice = self.module.proxy_setup_notice()
        for term in ['upstream-proxy', 'IP', 'port', 'username', 'password', 'Routing', 'disabled', 'direct', 'fails', 'replace-me.invalid', 'TCP 22', 'SSH']:
            self.assertIn(term, notice)

    def test_archive_rejects_traversal_and_links(self):
        for name, kind in [('../escape', tarfile.REGTYPE), ('/etc/file', tarfile.REGTYPE),
                           ('x-ui/link', tarfile.SYMTYPE), ('x-ui/device', tarfile.CHRTYPE)]:
            with self.subTest(name=name):
                member = tarfile.TarInfo(name)
                member.type = kind
                with self.assertRaises(ValueError):
                    self.module.validate_archive([member])

    def test_archive_requires_correct_digest(self):
        with self.assertRaises(ValueError):
            self.module.verify_digest(b'corrupted archive', '0' * 64)
        self.module.verify_digest(b'archive', hashlib.sha256(b'archive').hexdigest())

    def test_cli_menu_is_installed_as_executable_and_existing_menu_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            self.module.XUI_DIR = root / 'x-ui'
            self.module.XUI_DIR.mkdir()
            source = self.module.XUI_DIR / 'x-ui.sh'
            source.write_text('#!/bin/bash\nprintf "test-menu\\n"\n')
            source.chmod(0o644)
            self.module.CLI_PATH = root / 'bin/x-ui'
            self.module.CLI_PATH.parent.mkdir()
            self.module.install_cli_menu()
            result = subprocess.run([str(self.module.CLI_PATH)], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout, 'test-menu\n')
            self.assertEqual(self.module.CLI_PATH.stat().st_mode & 0o777, 0o755)
            self.module.CLI_PATH.write_text('# existing custom menu\n')
            self.module.install_cli_menu()
            self.assertEqual(self.module.CLI_PATH.read_text(), '# existing custom menu\n')

    def test_rollback_restores_ssh_socket_and_disables_unwanted_ssh_service(self):
        text = self.module.rollback_script()
        self.assertIn('/etc/ssh/sshd_config', text)
        self.assertIn('delete table inet proxy_bootstrap', text)
        self.assertNotIn('flush ruleset', text)
        self.assertIn('ssh.socket', text)
        self.assertIn('service-enabled', text)
        self.assertIn('systemctl disable ssh.service', text)
        self.assertIn('flock', text)
        self.assertIn('committed', text)
        self.assertIn('systemctl daemon-reload', text)
        self.assertIn('systemctl disable --now fail2ban', text)

    def test_systemd_units_follow_ordering_and_reload_conventions(self):
        firewall_unit = self.module.firewall_service_unit()
        self.assertIn('DefaultDependencies=no', firewall_unit)
        self.assertIn('Before=network-pre.target shutdown.target', firewall_unit)
        self.assertIn('Conflicts=shutdown.target', firewall_unit)
        self.assertIn('WantedBy=sysinit.target', firewall_unit)

        xui_unit = self.module.xui_service_unit()
        self.assertIn('ExecReload=/bin/kill -USR1 $MAINPID', xui_unit)
        self.assertIn('UMask=0077', xui_unit)

    def test_fail2ban_starts_only_during_commit_after_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            self.module.STATE_DIR = pathlib.Path(directory)
            state = {'phase': 'finalized'}
            order = mock.Mock()
            with mock.patch.object(self.module, 'verify_deployment', order.verify), \
                 mock.patch.object(self.module, 'verify_listeners', order.listeners), \
                 mock.patch.object(self.module, 'configure_fail2ban', order.fail2ban), \
                 mock.patch.object(self.module, 'run', order.run), \
                 mock.patch.object(self.module, 'save_state', order.save):
                self.module.remote_commit(state)
            names = [call[0] for call in order.mock_calls]
            self.assertEqual(names[:3], ['verify', 'listeners', 'fail2ban'])
            self.assertLess(names.index('fail2ban'), names.index('save'))

    def test_probe_options_disable_password_and_connection_reuse(self):
        remote = self.module.SSHRemote(self.options(), '/tmp/controller')
        command = remote.probe_command()
        self.assertIn('BatchMode=yes', command)
        self.assertIn('ControlPath=none', command)
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertIn('PreferredAuthentications=publickey', command)

    def test_sudo_phase_uses_terminal(self):
        remote = self.module.SSHRemote(self.options(), '/tmp/controller')
        remote.remote_script = '/tmp/proxy-bootstrap.test/deploy_proxy.py'
        remote.payload = 'safe-payload'
        with mock.patch.object(self.module, 'run') as command:
            remote.phase('prepare')
        self.assertTrue(command.call_args.kwargs.get('terminal'))
        self.assertFalse(command.call_args.kwargs.get('capture', False))
        self.assertTrue(command.call_args.args[0][-1].startswith('sudo -- python3 '))

    def test_root_bootstrap_does_not_require_sudo(self):
        remote = self.module.SSHRemote(self.options(), '/tmp/controller')
        remote.remote_script = '/tmp/proxy-bootstrap.test/deploy_proxy.py'
        remote.bootstrap_is_root = True
        remote.payload = 'safe-payload'
        with mock.patch.object(self.module, 'run') as command:
            remote.phase('prepare')
        self.assertTrue(command.call_args.args[0][-1].startswith('python3 '))

    def test_existing_target_user_is_rejected_without_changes(self):
        with mock.patch.object(pwd, 'getpwnam', return_value=object()):
            with self.assertRaises(RuntimeError):
                self.module.require_new_user('existing')

    def test_sudo_check_uses_generated_password_via_stdin(self):
        state = {'user': 'deploy', 'sudo_password': 'temporary-test-password'}
        with mock.patch.object(self.module, 'run') as command:
            self.module.verify_sudo(state)
        self.assertNotIn(state['sudo_password'], command.call_args.args[0])
        self.assertEqual(command.call_args.kwargs['data'], state['sudo_password'] + '\n')
        self.assertEqual(command.call_args.args[0][-1], 'true')

    def test_xray_key_output_variants(self):
        for label in ['Public key', 'PublicKey', 'Password', 'Password (PublicKey)']:
            with self.subTest(label=label):
                output = 'PrivateKey: ' + 'A' * 43 + '\n' + label + ': ' + 'B' * 43 + '\nHash32: unused\n'
                self.assertEqual(self.module.parse_x25519(output), ('A' * 43, 'B' * 43))
        with self.assertRaises(ValueError):
            self.module.parse_x25519('PrivateKey: ' + 'A' * 43)

    def test_vless_encryption_pair_is_not_mixed_with_other_auth_mode(self):
        decryption = 'mlkem768x25519plus.native.600s.' + 'A' * 43
        encryption = 'mlkem768x25519plus.native.0rtt.' + 'B' * 43
        first = f'Authentication: X25519, not Post-Quantum\n"decryption": "{decryption}"\n"encryption": "{encryption}"\n'
        second = 'Authentication: ML-KEM-768, Post-Quantum\n"decryption": "other-private"\n"encryption": "other-public"\n'
        self.assertEqual(self.module.parse_vlessenc(first + second), (decryption, encryption))
        with self.assertRaises(ValueError):
            self.module.parse_vlessenc(first.split('"encryption"')[0] + second)

    def test_generate_profile_keys_generates_reality_and_optional_cdn_vless_keys(self):
        x25519_out = 'PrivateKey: ' + 'A' * 43 + '\nPassword (PublicKey): ' + 'B' * 43 + '\n'
        vlessenc_out = (
            'Authentication: X25519, not Post-Quantum\n'
            '"decryption": "mlkem768x25519plus.native.600s.' + 'C' * 43 + '"\n'
            '"encryption": "mlkem768x25519plus.native.0rtt.' + 'D' * 43 + '"\n'
        )
        with mock.patch.object(
            self.module, 'run',
            side_effect=[types.SimpleNamespace(stdout=x25519_out), types.SimpleNamespace(stdout=vlessenc_out)],
        ):
            keys = self.module.generate_profile_keys('/usr/local/x-ui/bin/xray')
        self.assertEqual(keys['reality_private_key'], 'A' * 43)
        self.assertEqual(keys['reality_public_key'], 'B' * 43)
        self.assertNotIn('public_key', keys)
        self.assertNotIn('mldsa65_seed', keys)
        self.assertNotIn('mldsa65_verify', keys)
        self.assertNotIn('cdn_vless_encryption', keys)

        cdn_vlessenc_out = (
            'Authentication: X25519, not Post-Quantum\n'
            '"decryption": "mlkem768x25519plus.native.600s.' + 'E' * 43 + '"\n'
            '"encryption": "mlkem768x25519plus.native.0rtt.' + 'F' * 43 + '"\n'
        )
        with mock.patch.object(
            self.module, 'run',
            side_effect=[
                types.SimpleNamespace(stdout=x25519_out),
                types.SimpleNamespace(stdout=vlessenc_out),
                types.SimpleNamespace(stdout=cdn_vlessenc_out),
            ],
        ):
            cdn_keys = self.module.generate_profile_keys('/usr/local/x-ui/bin/xray', include_cdn=True)
        self.assertEqual(cdn_keys['cdn_vless_decryption'], 'mlkem768x25519plus.native.600s.' + 'E' * 43)
        self.assertEqual(cdn_keys['cdn_vless_encryption'], 'mlkem768x25519plus.native.0rtt.' + 'F' * 43)

    def test_probe_client_uses_xhttp_reality_and_local_inbound_address(self):
        state = dict(listen_ip='10.0.0.8', public_host='node.example.com', domain='node.example.com',
                     client_id='uuid', reality_public_key='public', short_id='1234', xhttp_path='/api/abcd1234',
                     vless_encryption='encrypted-vless')
        config = self.module.make_probe_config(state, 10809)
        self.assertEqual(config['inbounds'][0]['listen'], '127.0.0.1')
        self.assertEqual(config['inbounds'][0]['protocol'], 'socks')
        outbound = config['outbounds'][0]
        self.assertEqual(outbound['settings']['vnext'][0]['address'], '10.0.0.8')
        self.assertEqual(outbound['settings']['vnext'][0]['users'][0]['encryption'], 'encrypted-vless')
        stream = outbound['streamSettings']
        self.assertEqual((stream['network'], stream['security']), ('xhttp', 'reality'))
        self.assertEqual(stream['xhttpSettings'], {'path': '/api/abcd1234', 'mode': 'auto'})
        self.assertEqual(stream['realitySettings']['serverName'], 'node.example.com')
        self.assertNotIn('mldsa65Verify', stream['realitySettings'])

    @contextlib.contextmanager
    def mock_probe_env(self, **run_kwargs):
        state = dict(xray='/test/xray', client_id='uuid', domain='node.example.com',
                     reality_public_key='public', short_id='1234', xhttp_path='/api/abcd1234')
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(self.module.subprocess, 'Popen', return_value=process), \
             mock.patch.object(self.module.socket, 'socket') as reservation, \
             mock.patch.object(self.module.socket, 'create_connection'), \
             mock.patch.object(self.module.subprocess, 'run', **run_kwargs) as run_mock, \
             contextlib.redirect_stdout(io.StringIO()):
            reservation.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 10809)
            yield state, process, run_mock

    def assert_proxied_curl_clears_noproxy(self, cmd):
        self.assertEqual(cmd.count('--noproxy'), 1, f'expected single --noproxy in {cmd!r}')
        self.assertEqual(cmd[cmd.index('--noproxy') + 1], '', f'expected empty --noproxy in {cmd!r}')
        self.assertFalse(any(arg.startswith('--noproxy=') for arg in cmd), f'unexpected --noproxy= in {cmd!r}')

    def test_failed_https_probe_stops_its_client(self):
        with self.mock_probe_env(side_effect=subprocess.CalledProcessError(35, ['curl'])) as (state, process, _):
            with self.assertRaises(RuntimeError):
                self.module.probe_proxy(state)
        process.terminate.assert_called_once()
        process.wait.assert_called_once()

    def test_probe_proxy_does_not_bypass_socks_with_wildcard_noproxy(self):
        curl_result = subprocess.CompletedProcess(['curl'], 0, stdout='200', stderr='')
        with self.mock_probe_env(return_value=curl_result) as (state, _, run_mock):
            self.module.probe_proxy(state)
        run_mock.assert_called_once()
        cmd = run_mock.call_args.args[0]
        self.assertEqual(cmd[cmd.index('--socks5-hostname') + 1], '127.0.0.1:10809')
        self.assert_proxied_curl_clears_noproxy(cmd)

    def test_integration_check_proxied_curl_commands_clear_noproxy(self):
        tree = ast.parse(INTEGRATION_SCRIPT.read_text(), filename=str(INTEGRATION_SCRIPT))
        proxy_flags = {'--socks5-hostname', '--socks5', '--proxy', '-x'}
        proxied_curls = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.List) or not node.elts:
                continue
            first = node.elts[0]
            if not (isinstance(first, ast.Constant) and first.value == 'curl'):
                continue
            literal_args = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if proxy_flags.intersection(literal_args):
                proxied_curls.append(literal_args)
        self.assertGreaterEqual(len(proxied_curls), 2)
        for cmd in proxied_curls:
            self.assert_proxied_curl_clears_noproxy(cmd)

    def test_remote_prepare_executes_phases_in_order(self):
        with tempfile.TemporaryDirectory() as directory:
            self.module.STATE_DIR = pathlib.Path(directory) / 'state'
            self.module.INSTALLED_SCRIPT = str(pathlib.Path(directory) / 'libexec/deploy_proxy.py')
            options = vars(self.options()).copy()
            options.update(public_host='node.example.com', listen_ip='10.0.0.8', old_port=22)
            order = mock.Mock()
            with mock.patch.object(self.module, 'preflight', order.preflight), \
                 mock.patch.object(self.module, 'install_dependencies', order.dependencies), \
                 mock.patch.object(self.module, 'provision_user', order.user), \
                 mock.patch.object(self.module, 'configure_web_stack', order.web_stack), \
                 mock.patch.object(self.module, 'install_panel', order.panel), \
                 mock.patch.object(self.module, 'enable_bbr', order.bbr), \
                 mock.patch.object(self.module, 'configure_ssh_and_firewall', order.network), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.module.remote_prepare(options)
            self.assertEqual(
                [call[0] for call in order.mock_calls],
                ['preflight', 'dependencies', 'user', 'web_stack', 'panel', 'bbr', 'network'],
            )

    def test_subscription_requires_matching_xhttp_reality_parameters(self):
        state = dict(public_host='node.example.com', domain='node.example.com', client_id='uuid',
                     reality_public_key='B' * 43, short_id='0123456789abcdef', xhttp_path='/api/abcd1234',
                     vless_encryption='mlkem768x25519plus.native.0rtt.' + 'E' * 43)
        params = dict(type='xhttp', security='reality', path='/api/abcd1234', mode='auto',
                      sni=state['domain'], sid=state['short_id'], pbk=state['reality_public_key'],
                      encryption=state['vless_encryption'])
        base = 'vless://uuid@node.example.com:443?'
        link = self.module.validate_subscription(base + urllib.parse.urlencode(params), state)
        self.assertTrue(link.startswith('vless://uuid@node.example.com:443?'))
        for key in ['pbk', 'sid', 'sni', 'path', 'mode', 'encryption']:
            for value in [None, 'wrong']:
                with self.subTest(key=key, value=value):
                    bad = dict(params)
                    if value is None:
                        bad.pop(key)
                    else:
                        bad[key] = value
                    with self.assertRaises(RuntimeError):
                        self.module.validate_subscription(base + urllib.parse.urlencode(bad), state)

    def test_fetch_subscription_retries_and_sends_domain_host_header(self):
        state = dict(sub_port=2096, sub_path='/subsecret/', sub_id='abc123', domain='node.example.com')
        fake_response = mock.MagicMock()
        fake_response.__enter__.return_value.read.return_value = b'vless://example'
        opener = mock.Mock()
        opener.open.side_effect = [OSError('starting up'), fake_response]
        with mock.patch.object(self.module.urllib.request, 'build_opener', return_value=opener), \
             mock.patch.object(self.module.time, 'sleep'):
            payload = self.module.fetch_subscription_payload(state)
        self.assertEqual(payload, 'vless://example')
        self.assertEqual(opener.open.call_count, 2)
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, 'http://127.0.0.1:2096/subsecret/abc123')
        self.assertEqual(req.get_header('Host'), 'node.example.com')

    def test_verify_https_endpoints_checks_site_panel_sub_and_json_sub_with_retries(self):
        state = dict(domain='node.example.com', listen_ip='10.0.0.8',
                     panel_path='/panel/', sub_path='/sub/', sub_json_path='/json/', sub_id='abc')
        responses = [
            subprocess.CalledProcessError(7, ['curl']),
            types.SimpleNamespace(stdout='200'),
            types.SimpleNamespace(stdout='200'),
            types.SimpleNamespace(stdout='200'),
            types.SimpleNamespace(stdout='200'),
        ]
        with mock.patch.object(self.module, 'run', side_effect=responses) as run_mock, \
             mock.patch.object(self.module.time, 'sleep'):
            self.module.verify_https_endpoints(state)
        urls = [call.args[0][-1] for call in run_mock.call_args_list]
        self.assertIn('https://node.example.com/', urls)
        self.assertIn('https://node.example.com/panel/', urls)
        self.assertIn('https://node.example.com/sub/abc', urls)
        self.assertIn('https://node.example.com/json/abc', urls)

    def test_firewall_exposes_only_ssh_http_and_https(self):
        for ports in ([22, 2222], [2222]):
            with self.subTest(ports=ports):
                rules = self.module.firewall_rules(ports)
                self.assertIn('policy drop', rules)
                self.assertIn('80', rules)
                self.assertIn('443', rules)
                self.assertNotIn('2096', rules)
                self.assertNotIn('2053', rules)
                self.assertNotIn('8443', rules)
                self.assertNotIn('flush ruleset', rules)
                self.assertIn('ipv6-icmp', rules)

    def test_final_ssh_policy(self):
        config = self.module.final_ssh_config(2222)
        for line in ['Port 2222', 'PermitRootLogin no', 'PasswordAuthentication no',
                     'KbdInteractiveAuthentication no', 'PubkeyAuthentication yes']:
            self.assertIn(line, config.splitlines())

    def test_inbound_uses_xhttp_reality_self_steal_and_int_tgid(self):
        state = dict(domain='node.example.com', nginx_port=8443, xhttp_path='/api/abcd1234',
                     client_id='test-uuid', sub_id='sub-id',
                     reality_private_key='private', reality_public_key='public', short_id='1234567890abcdef',
                     public_host='node.example.com', listen_ip='10.0.0.8',
                     spider_x='/random',
                     vless_decryption='server-encryption', vless_encryption='client-encryption')
        inbound = self.module.make_inbound(state)
        self.assertEqual(inbound['port'], 443)
        self.assertEqual(inbound['listen'], '10.0.0.8')
        stream = json.loads(inbound['streamSettings'])
        self.assertEqual((stream['network'], stream['security']), ('xhttp', 'reality'))
        self.assertEqual(stream['xhttpSettings']['path'], '/api/abcd1234')
        self.assertEqual(stream['xhttpSettings']['mode'], 'auto')
        self.assertEqual(stream['xhttpSettings']['xmux'], {'hKeepAlivePeriod': 10})
        self.assertEqual(stream['realitySettings']['target'], '127.0.0.1:8443')
        self.assertEqual(stream['realitySettings']['serverNames'], ['node.example.com'])
        self.assertEqual(stream['realitySettings']['settings']['serverName'], 'node.example.com')
        self.assertNotIn('mldsa65Seed', stream['realitySettings'])
        self.assertNotIn('mldsa65Verify', stream['realitySettings']['settings'])
        settings = json.loads(inbound['settings'])
        self.assertEqual(settings['decryption'], 'server-encryption')
        self.assertEqual(settings['encryption'], 'client-encryption')
        self.assertNotIn('fallbacks', settings)
        client = settings['clients'][0]
        self.assertEqual(client['flow'], '')
        self.assertIs(type(client['tgId']), int)
        self.assertEqual(client['tgId'], 0)
        self.assertEqual(json.loads(inbound['sniffing'])['destOverride'], ['http', 'tls', 'quic'])
        self.assertEqual(inbound['shareAddr'], 'node.example.com')
        self.assertEqual(inbound['shareAddrStrategy'], 'custom')

    def test_verify_listeners_checks_loopback_services_and_external_ports(self):
        state = dict(ui_port=2053, sub_port=2096, nginx_port=8443, ssh_port=2222)
        ss_ok = '\n'.join([
            'LISTEN 0 4096 127.0.0.1:2053 0.0.0.0:*',
            'LISTEN 0 4096 127.0.0.1:2096 0.0.0.0:*',
            'LISTEN 0 511 127.0.0.1:8443 0.0.0.0:*',
            'LISTEN 0 511 0.0.0.0:80 0.0.0.0:*',
            'LISTEN 0 4096 10.0.0.8:443 0.0.0.0:*',
            'LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:*',
        ])
        sshd_ok = 'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n'
        with mock.patch.object(
            self.module, 'run',
            side_effect=[types.SimpleNamespace(stdout=ss_ok), types.SimpleNamespace(stdout=sshd_ok)],
        ):
            self.module.verify_listeners(state)

        ss_exposed_nginx = ss_ok.replace('127.0.0.1:8443', '0.0.0.0:8443')
        with mock.patch.object(self.module, 'run', return_value=types.SimpleNamespace(stdout=ss_exposed_nginx)):
            with self.assertRaises(RuntimeError):
                self.module.verify_listeners(state)

    def test_handoff_never_commits_before_final_probe(self):
        remote = mock.Mock()
        self.module.handoff(remote)
        self.assertEqual(remote.mock_calls, [mock.call.prepare(), mock.call.save_credentials(), mock.call.probe(),
                         mock.call.finalize(), mock.call.probe(), mock.call.commit()])

    def test_missing_local_credentials_prevents_ssh_lockdown(self):
        remote = mock.Mock()
        remote.save_credentials.side_effect = OSError('disk full')
        with self.assertRaises(OSError):
            self.module.handoff(remote)
        remote.finalize.assert_not_called()
        remote.commit.assert_not_called()

    def test_failed_first_probe_aborts_before_finalize_and_commit(self):
        remote = mock.Mock()
        remote.probe.side_effect = RuntimeError('connection failed')
        with self.assertRaises(RuntimeError):
            self.module.handoff(remote)
        remote.finalize.assert_not_called()
        remote.commit.assert_not_called()

    def test_failed_second_probe_aborts_before_commit(self):
        remote = mock.Mock()
        remote.probe.side_effect = [None, RuntimeError('connection failed')]
        with self.assertRaises(RuntimeError):
            self.module.handoff(remote)
        remote.finalize.assert_called_once()
        remote.commit.assert_not_called()


if __name__ == '__main__':
    unittest.main()
