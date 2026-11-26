# Развёртывание личного прокси

## История версий

- **Первичная версия и доработки (6–7 ноября 2026):** VLESS/gRPC/REALITY на 443 с
  внешним сайтом, ML-DSA-65, VLESS encryption (`mlkem768x25519plus`),
  заготовкой fail-closed SOCKS5 (`upstream-proxy`) и правилом `YouTube → direct`.

## Переход на VLESS + XHTTP + REALITY Self-Steal с доменом, nginx и Let's Encrypt

Цель: на вход передаются SSH-доступ к чистой Ubuntu/Debian VM и `--domain` (DNS
A-запись без CDN-проксирования); на выходе — готовый `VLESS + XHTTP + REALITY`
сервер со статическим сайтом-заглушкой, валидным сертификатом Let's Encrypt,
панелью 3x-ui и скрытыми подписками за nginx на порту `443`, плюс готовые URL
панели и подписки (без SSH-туннель алиасов и сырой `vless://`-ссылки в выводе).

### Учтённые практические выводы

1. **`Client.tgId: 0` (int64):** строковое значение ломает JSON unmarshal в 3x-ui
   v3.6.0 при создании/редактировании клиентов.
2. **`Target: 127.0.0.1:<nginx_port>`:** указание `<domain>:443` создаёт
   рекурсивную петлю Xray → Xray и OOM-kill.
3. **Без `ML-DSA-65` на Let's Encrypt ECDSA:** длина цепочки ECDSA (~3441 B)
   меньше требуемых >3500 B (`padding: -103`). Оставлены X25519 REALITY +
   `X25519MLKEM768` TLS + `mlkem768x25519plus` VLESS encryption.
4. **Nginx self-steal:** порт `80` (ACME + 301) остаётся для `certbot renew`,
   HTTPS на `127.0.0.1:8443` с `port_in_redirect off`, `ssl_session_tickets off`,
   `X-Forwarded-Host $http_host`, `map` для WebSocket `Connection` и скрытыми
   путями панели и подписок (`/sub`, `/json`).
5. **Sniffing `["http", "tls", "quic"]`:** перехват QUIC-трафика YouTube в
   правило `direct`.
6. **Безопасность и надёжность (по результатам независимых ревью):**
   - `os.umask(0o022)` в `remote_main` (иначе `certbot --webroot` даёт `403`);
   - `/var/www/site` остаётся у `root:root` (`0755`/`0644`), без `chown` на
     непривилегированного пользователя;
   - `preflight` отклоняет коллизию `old_port` с сервисными портами;
   - резервирование внутренних портов 3x-ui (`11111`, `62789`), валидация
     punycode-доменов (`<=253`) и IPv6 в `--public-host`;
   - единый `poll_until` с ретраями для `wait_panel`, `fetch_subscription_payload`,
     `verify_https_endpoints`, `probe_proxy`, `configure_fail2ban`, `SSHRemote.probe`;
   - `proxy-bootstrap-firewall.service` с `DefaultDependencies=no` и `WantedBy=sysinit.target`;
   - `x-ui.service` с `ExecReload=/bin/kill -USR1 $MAINPID`;
   - откат на Ubuntu 24.04 корректно отключает `ssh.service`, если ранее был
     активен только `ssh.socket`;
   - в `integration_check.py` используется актуальный endpoint 3x-ui v3.6.0
     `panel/api/clients/add` вместо удалённого `panel/api/inbounds/addClient`.

### Статус проверок

- **Выполнено (TDD Red → Green → Review → Simplifier/Readability → Green):**
  - `deploy_proxy.py` вынесен в отдельный Python-файл, `deploy-proxy.sh` — тонкая Bash-обёртка.
  - `bash -n ./deploy-proxy.sh` — OK.
  - `python3 -m py_compile ./deploy_proxy.py ./test_deploy.py ./integration_check.py` — OK.
  - `python3 -m unittest discover -s . -p 'test_*.py' -v` — 43 теста, OK.
  - Отдельные проходы ревью дефектов и читаемости выполнены, все Critical,
    Important и Minor замечания закрыты.
- **Ограничения проверки:** Docker daemon на локальной машине был остановлен,
  поэтому обновлённый `integration_check.py` проверен синтаксически (`py_compile`),
  но в контейнере не запускался. Полный деплой и systemd-откат на отдельной
  чистой VM не прогонялись.
