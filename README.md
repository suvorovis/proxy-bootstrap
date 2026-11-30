# Развёртывание 3x-ui (VLESS + XHTTP + REALITY Self-Steal)

Основная логика находится в **deploy_proxy.py** (Python 3 стандартной
библиотеки, сторонние пакеты локально не требуются); **deploy-proxy.sh** —
тонкая Bash-обёртка, вызывающая `deploy_proxy.py`. На управляющей машине нужны
`python3`, `ssh`, `ssh-keygen`. На новой VM — Ubuntu/Debian с systemd, Python 3,
SSH и доступом к GitHub/apt/Let's Encrypt. Поддержаны `amd64` и `arm64`.

## Перед запуском (DNS и фаервол провайдера)

1. Зарегистрируйте домен и создайте **A-запись** `ваш-домен → IP новой VM`.
   Если DNS в Cloudflare — обязательно режим **DNS only (серое облако)**,
   без проксирования CDN (иначе REALITY-рукопожатие не пройдёт).
2. Если планируете резервный профиль `--cdn-domain`: на время первого запуска
   второй домен тоже должен указывать напрямую на IP VM (DNS-only / проксирование
   CDN временно выключено), чтобы Certbot выпустил SAN-сертификат по HTTP-01.
   После установки включите проксирование CDN (в Cloudflare: `SSL/TLS → Full (Strict)`,
   и оставьте доступным `/.well-known/acme-challenge/` по HTTP без принудительного
   редиректа/кэширования для автопродления сертификата).
3. Во внешнем фаерволе провайдера (если включён) должны быть открыты TCP
   `80` (выпуск и автопродление Let's Encrypt), `443` (VLESS/XHTTP/REALITY и
   self-steal HTTPS) и выбранный новый SSH-порт (по умолчанию `2222`).

## Запуск

Из каталога со скриптом, для **новой** VM:

```bash
bash ./deploy-proxy.sh root@NEW_VM_IP --domain example.com --email you@example.com --port 22
```

Либо через существующий SSH alias (без `--email` certbot зарегистрируется без почты):

```bash
bash ./deploy-proxy.sh new-vps --domain example.com
```

Скрипт отказывается перезаписывать существующую установку 3x-ui и имеющиеся
правила firewall (`nftables`/`iptables`/`ufw`). Это установщик для чистой VM.

По умолчанию используется `~/.ssh/id_rsa` и публичный ключ `~/.ssh/id_rsa.pub`,
создаётся **новый** пользователь `deploy`. Приватный ключ не копируется на VM.
Если ключ с паролем, добавьте его в агент заранее (`ssh-add ~/.ssh/id_rsa`).

Основные параметры:

| Параметр | По умолчанию / назначение |
|---|---|
| `--domain` | **Обязательный.** DNS-домен с A-записью на IP VM (DNS-only) |
| `--cdn-domain` | Опциональный второй домен для резервного `VLESS + XHTTP + TLS` через CDN (Gcore, BunnyCDN, Fastly, CloudFront, Cloudflare и др.) |
| `--cdn-address` | Опциональный edge-IP/хост CDN для записи на странице `Hosts` в 3x-ui; по умолчанию равен `--cdn-domain` |
| `--email` | Email для Let's Encrypt (опционально) |
| `--port` | Начальный SSH-порт; без параметра — из SSH config |
| `--ssh-port` | Новый SSH-порт, `2222` |
| `--user` | Новый sudo-пользователь, `deploy`; существующий аккаунт не изменяется |
| `--identity`, `--public-key` | Пути к SSH-ключу и публичному ключу |
| `--ui-port` | Локальный loopback-порт панели 3x-ui (`2053`, только `127.0.0.1`) |
| `--sub-port` | Локальный loopback-порт подписок 3x-ui (`2096`, только `127.0.0.1`) |
| `--nginx-port` | Локальный loopback-порт HTTPS nginx для self-steal (`8443`, только `127.0.0.1`) |
| `--cdn-port` | Локальный loopback-порт для CDN XHTTP inbound за nginx (`10086`, только `127.0.0.1`) |
| `--name` | Префикс имени локального файла recovery credentials |
| `--public-host` | Внешний адрес в ссылках VLESS; по умолчанию равен `--domain` |
| `--skip-upgrade` | Пропустить `apt upgrade` (`apt update` выполняется всегда) |

VLESS слушает TCP `443`, ACME/редирект — TCP `80`. Порты SSH/UI/sub/nginx
(и `cdn` при `--cdn-domain`) должны быть уникальны, в диапазоне `1024..65535`
и не пересекаться с внутренними портами 3x-ui (`11111`, `62789`).

## Архитектура и что выполняется

Схема трафика на порту `443`:
- **Клиент VLESS/XHTTP/REALITY → `:443` (Xray)** → VPN-туннель.
- **Браузер / сканер / панель / подписки → `:443` (Xray REALITY) → `127.0.0.1:8443` (nginx TLS)** →
  - `/` — многостраничный статический сайт-заглушка (Audio DSP & Studio Utilities, чистые HTML/CSS/JS без внешних CDN);
  - `/<random-panel-path>/` → `127.0.0.1:2053` (панель 3x-ui);
  - `/<random-sub-path>/` и `/<random-json-path>/` → `127.0.0.1:2096` (подписки 3x-ui);
  - `/cdn/<random>` *(при `--cdn-domain`, в отдельном `server`-блоке без панели и подписок)* → `127.0.0.1:10086` (`VLESS + XHTTP`, `mode: packet-up`, `mlkem768x25519plus`, без буферизации nginx) — резервный профиль через CDN, привязанный к клиенту `primary` и нативной записи на странице **Хосты (`Hosts`)** в 3x-ui v3.6.0.

Этапы установки:

1. **Preflight:** проверка чистой Ubuntu/Debian с systemd, свободных портов (`80`, `443`, `ui`, `sub`, `nginx`, `ssh`, плюс `cdn` при `--cdn-domain`) и отсутствия конфликта с начальным SSH-портом.
2. **Зависимости:** `apt update`/`upgrade` и установка `nginx`, `certbot`, `nftables`, `fail2ban`, `openssl`, `curl`, `python3-bcrypt`, `python3-systemd` и др. (под `umask 0022`, чтобы webroot-токены certbot были читаемы для nginx).
3. **Пользователь:** создание нового sudo-пользователя с ключ-доступом и случайным sudo-паролем, проверка реального `sudo`.
4. **Web-стек (self-steal):**
   - раскладка статического сайта в `/var/www/site` (владелец `root:root`, права `0755`/`0644`);
   - настройка nginx на порт `80` (`/.well-known/acme-challenge/` + `301` на HTTPS);
   - выпуск сертификата Let's Encrypt (`certbot certonly --webroot`) и deploy-хук `/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh`;
   - переключение nginx на итоговый конфиг: `80` (для `certbot renew`) + `127.0.0.1:8443 ssl http2` с `port_in_redirect off`, `ssl_protocols TLSv1.2 TLSv1.3`, `ssl_session_tickets off`, `X-Forwarded-Host` и проксированием скрытых путей панели и подписок.
5. **3x-ui v3.6.0 + XHTTP/REALITY:**
   - скачивание релиза с проверкой закреплённого SHA-256 (`amd64`/`arm64`), установка `/usr/bin/x-ui`;
   - генерация новых X25519-ключей REALITY, пары VLESS encryption (`mlkem768x25519plus.native`, `600s` / `0rtt`), UUID, `shortId`, `xhttp_path` (`/api/<hex>`) и скрытых путей панели и подписок;
   - создание inbound `VLESS XHTTP REALITY` на `:443`: `network: xhttp` (`mode: auto`, `xmux: {"hKeepAlivePeriod": 10}`), `security: reality`, `target: 127.0.0.1:8443`, `serverNames: [<domain>]`, `sniffing: ["http", "tls", "quic"]`, `Client.tgId: 0` (int64), `shareAddrStrategy: custom`;
   - регистрация заготовки SOCKS5 outbound `upstream-proxy`: правила `YouTube → direct` и `TCP 22 (SSH) → direct` включены, правило `tcp,udp → upstream-proxy` выключено.
6. **Сеть и безопасный SSH-переход:** включение BBR+fq, 10-минутный таймер отката, таблица `inet proxy_bootstrap` в `nftables` (открыты только `80`, `443` и SSH), независимая проверка SSH по ключу, закрытие root/паролей и старого порта, повторная проверка, запуск `fail2ban` и отключение отката.
7. **Сквозная самопроверка:** проверка API 3x-ui, подписки (`Host: <domain>`), синтаксиса Xray, HTTPS-ответов `200` через `:443` для сайта, панели, обычной и JSON-подписки, а также реальный HTTPS-запрос (`https://example.com`) через временный локальный Xray-клиент `VLESS/XHTTP/REALITY`.

## Что выводится после запуска

Сразу после успешного прогона скрипт печатает и сохраняет локально в
`~/.local/state/proxy-bootstrap/<name>-<target>.json` (права `600`) всё нужное
для подключения:

- **Decoy site:** `https://<domain>/`
- **Panel URL (HTTPS на 443):** `https://<domain>/<random-panel-path>/`, логин и пароль
- **Subscription URL (HTTPS на 443, скрытый путь):** `https://<domain>/<random-sub-path>/<sub_id>`
- **Linux sudo password** (сохранён также в `/var/lib/proxy-bootstrap/state.json`, root only)

> **Важно про клиент:** Xray 26.7.28 в 3x-ui v3.6.0 по умолчанию требует на
> клиенте ядро **Xray-core ≥ 26.3.27** для REALITY и поддержку `xhttp` +
> `mlkem768x25519plus`.

## Учтённые особенности из практической настройки

Эти проблемы были пойманы и воспроизведены на реальном сервере и теперь
закрыты кодом и тестами установщика:

1. **`Client.tgId` в 3x-ui v3.6.0 — строго `int64` (`0`), не `""`:** пустая строка
   ломает парсинг JSON в Go (`cannot unmarshal string into Go struct field Client.tgId of type int64`)
   при последующем добавлении/редактировании клиентов в панели.
2. **`Target` в REALITY обязан быть `127.0.0.1:<nginx_port>`, а НЕ `<domain>:443`:**
   указание `<domain>:443` создаёт бесконечную петлю Xray → Xray и мгновенно
   роняет `xray` по OOM. При ручном редактировании инбаунда в UI следите, чтобы
   `Target` оставался `127.0.0.1:8443`, а домен был только в `SNI`.
3. **Без `ML-DSA-65` на Let's Encrypt ECDSA self-steal:** стандартная цепочка
   ECDSA Let's Encrypt имеет длину ~3441 байт, а подпись ML-DSA-65 требует >3500
   байт и падает на каждом рукопожатии с `hs.handshake() err: payload[0]: 11, padding: -103`.
   Постквантовая защита сохраняется через `X25519MLKEM768` (TLS) и
   `mlkem768x25519plus` (VLESS encryption).
4. **Nginx за Xray (`127.0.0.1:8443`):**
   - `port_in_redirect off;` — чтобы редиректы не подставляли `:8443`;
   - `ssl_session_tickets off;` — для стабильности REALITY self-steal;
   - `proxy_set_header X-Forwarded-Host $http_host;` — иначе `SubService` в 3x-ui
     v3.6.0 берёт `X-Real-IP` (`127.0.0.1`) раньше `Host`;
   - при `subDomain = <domain>` локальные запросы к `127.0.0.1:<sub_port>`
     должны передавать `Host: <domain>`, иначе 3x-ui отвечает `403 Forbidden`;
   - порт `80` сохраняется в итоговом конфиге nginx для автопродления `certbot renew`.
5. **Опционально для реального IP клиента в панели:** при `xver: 0` панель видит
   `127.0.0.1` (защитой от перебора служит длинный случайный `panel_path`). При
   желании передавать реальный IP в логи и лимитер входа можно переключить
   `xver: 1` в REALITY + `proxy_protocol` / `set_real_ip_from 127.0.0.1` в nginx.
6. **Sniffing `["http", "tls", "quic"]`:** добавление `quic` позволяет правилу
   `YouTube → direct` перехватывать и HTTP/3 (QUIC) трафик YouTube.
7. **Права `/var/www/site` и `umask 0022`:** webroot принадлежит `root:root`
   (`0755`/`0644`), а `remote_main` использует `umask 0022`, чтобы `certbot --webroot`
   создавал читаемые для `www-data` challenge-файлы.
8. **XHTTP `xmux` (keepalive для обоих инбаундов и ротация по запросам для CDN):**
   установщик задаёт `xhttpSettings.xmux` для обоих XHTTP-инбаундов:
   - `VLESS XHTTP REALITY`: `{"hKeepAlivePeriod": 10}` — только HTTP/2 `PING`
     каждые 10 секунд (удерживает длинные и простаивающие соединения живыми за
     NAT; при прямом подключении без CDN нет nginx-лимита запросов на одно
     H2-соединение);
   - `VLESS XHTTP CDN`: `{"hKeepAlivePeriod": 10, "hMaxRequestTimes": "600-900"}` —
     помимо H2 keepalive клиент плавно переводит новые потоки на свежее
     H2-соединение после 600–900 запросов, не дожидаясь резкого `GOAWAY` от
     edge-узла CDN на стандартном лимите nginx `keepalive_requests 1000` (в
     режиме `packet-up` этот лимит достигается быстро и без `hMaxRequestTimes`
     обрывает параллельные аплоады).

   `3x-ui v3.6.0` автоматически вырезает `xmux` из серверного `config.json` и
   пробрасывает его в подписки: в параметр `extra` VLESS-ссылок, в
   `streamSettings.xhttpSettings.xmux` JSON-подписки и в `xhttp-opts.reuse-settings`
   Clash-подписки.
   - **Почему не задаются `hMaxReusableSecs` и `maxConnections`:** `hKeepAlivePeriod: 10`
     уже удерживает H2-соединение живым без принудительной ротации по времени, а
     фиксированный пул `maxConnections` без надобности плодит лишние TLS-рукопожатия.
   - **Важно при ручном редактировании в Web UI 3x-ui v3.6.0:** форма инбаунда
     подставляет дефолты Zod (`maxConcurrency: "16-32"`, `hMaxRequestTimes: "600-900"`,
     `hMaxReusableSecs: "1800-3000"`) на отсутствующие поля `xmux`. При сохранении
     инбаунда через UI очищайте лишние поля в секции `xmux`, если не хотите
     включить их случайно.
   - **Особенность macOS-клиентов с `mapDns` / FakeDNS (`incy` Desktop 3.9.x):**
     при включённых `Internal (mapped DNS)` (`198.18.0.1`, пул `240.0.0.0/4`) и
     `Capture system DNS` закрепление IP сервера (`endpointPinned=true`) работает
     только для `VLESS + TCP/RAW + REALITY`. Для `XHTTP + TLS` и `XHTTP + REALITY`
     при каждом переоткрытии H2-соединения (по `hMaxRequestTimes`, по `GOAWAY`
     от CDN или после сна) клиент заново резолвит домен через системный `mapDns`,
     получает `240.0.0.x` вместо реального IP и падает с `Network is unreachable
     (os error 51)`. Переключение системного DNS на `1.1.1.1`/`8.8.8.8` с байпасом
     мимо TUN обходит падение, но отправляет системные DNS-запросы открытым UDP:53
     мимо туннеля. Чтобы сохранить `Internal (mapped DNS)` + `Capture system DNS`
     без утечки DNS, закрепите IP доменов прокси в `/etc/hosts` на macOS.

## Необязательный исходящий SOCKS5-прокси (fail-closed)

На новой VM создаётся outbound `upstream-proxy` с демонстрационными
TEST-NET IP (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) и `CHANGE_ME_`
credentials, а правило `tcp,udp → upstream-proxy` изначально выключено.

Чтобы перевести весь трафик (кроме YouTube и исходящего SSH по TCP `22`) строго на один фиксированный прокси
без fallback на `direct`:

1. В **Xray Settings → Outbounds → `upstream-proxy`** подставьте реальные IP,
   порт, логин и пароль.
2. В **Xray Settings → Routing** включите правило `tcp,udp → upstream-proxy` и
   примените конфиг.
3. Правило YouTube (`youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com` и др. → `direct`)
   уже включено выше правила прокси.
4. Правило исходящего SSH (`network: tcp`, `port: 22` → `direct`) также включено
   выше правила прокси, чтобы `git` и SSH работали напрямую, если upstream
   SOCKS5-прокси блокирует исходящий порт `22`. Правила блокировки приватных
   адресов (`geoip:private`) и BitTorrent остаются выше и сохраняют приоритет;
   при необходимости правило можно отключить в UI.
5. При необходимости добавьте дополнительные direct-домены в заготовку
   `full:replace-me.invalid → direct` (выше правила прокси) и включите её.

Если прокси упадёт — напрямую продолжат работать только явно включённые
`direct`-правила выше него (YouTube, TCP `22` и ваши direct-домены), а весь
остальной трафик остановится (в `direct` не утечёт).

## Настройка CDN-профиля (`--cdn-domain`)

Если передать `--cdn-domain cdn.example.com` (и опционально `--cdn-address 203.0.113.10`), установщик автоматически:
- выпускает один SAN-сертификат Let's Encrypt сразу на `--domain` и `--cdn-domain`;
- создаёт отдельный HTTPS-блок nginx только для `--cdn-domain` с собственным статическим сайтом в `/var/www/site-cdn` (отличным от заглушки `--domain`) + `/cdn/<random>` → `127.0.0.1:10086` без буферизации; панель и подписки через CDN-домен недоступны;
- создаёт inbound `VLESS XHTTP CDN` (`127.0.0.1:10086`, `security: none`, `mode: packet-up`, сквозное шифрование `mlkem768x25519plus`), привязывает к нему того же клиента `primary` и добавляет запись на странице **Хосты (`Hosts`)** в 3x-ui v3.6.0 (`Address: --cdn-address` или `--cdn-domain`, `Port: 443`, `Security: tls`, `SNI/Host: --cdn-domain`, `fp: chrome`, `alpn: h2,http/1.1`).

На время первого запуска `--cdn-domain` должен указывать напрямую на IP VM (DNS-only), чтобы Certbot выпустил SAN-сертификат по HTTP-01. После установки переведите `--cdn-domain` на выбранный CDN.

### Пошаговая настройка на примере Gcore CDN

Весь DNS зоны можно оставить у текущего DNS-провайдера (например, Cloudflare) — переносить корневой домен `--domain` не нужно.

1. В Gcore Customer Portal перейдите в **CDN → CDN resources → Create CDN resource**:
   - **Custom domain:** `cdn.example.com`;
   - **Origin:** IP вашей VM (`203.0.113.20`), порт `443`, **Host header override:** `cdn.example.com`.
2. В вашем DNS для `cdn.example.com`:
   - удалите временную A-запись и создайте **CNAME** на выданный Gcore адрес (вида `cl-xxxxxxxx.gcorecdn.com`);
   - если DNS в Cloudflare — обязательно **DNS only (серое облако)**, иначе трафик пойдёт через Cloudflare вместо Gcore;
   - корневую A-запись `--domain` (`node.example.com → IP VM`, серое облако) не трогайте.
3. В мастере интеграции Gcore выберите тип **Website**, откройте `http://cdn.example.com/` (или пропустите шаг, чтобы зайти в настройки ресурса).
4. В настройках ресурса `cdn.example.com` в Gcore выставите:
   - **Options → General → Origin pull protocol:** **`HTTPS`** (иначе nginx на `:443` вернёт `400 The plain HTTP request was sent to HTTPS port`) + **Origin SNI / Host header** = `cdn.example.com`;
   - **SSL:** включить бесплатный **Let's Encrypt** сертификат (выпустится после появления CNAME);
   - **Allowed HTTP methods:** разрешить **`GET`**, **`POST`**, **`HEAD`** (без `POST` XHTTP `packet-up` вернёт `405`);
   - **Cache → CDN caching:** выключить (`Do not cache`) на весь ресурс или в **Rules** для паттерна `^/cdn/<random>`;
   - **Custom read timeout:** включить и выставить побольше (например, максимум в UI — **`120s`** вместо дефолтных `30s`), иначе на долгих потоках и паузах ожидания ответа (SSE, AI API и др.) edge-узел будет рвать `GET`-downlink XHTTP по таймауту через 30 секунд (`EOF`/`504`);
   - **WAAP / Bot Protection:** выключить (или добавить bypass для `/cdn/<random>`), чтобы антибот не подмешивал JS-скрипты и cookies;
   - **Redirect HTTP to HTTPS:** оставить выключенным (удобнее для автопродления `certbot renew`).
5. Подождите 5–15 минут, пока Gcore раскатает конфиг на edge-узлы, и проверьте `https://cdn.example.com/` (`HTTP 200`).
6. Если провайдер клиента режет именно тот edge-IP, в который резолвится CNAME, подберите рабочий edge-IP того же CDN и укажите его на странице **Хосты (`Hosts`)** в 3x-ui (поле **Address**), оставив `SNI` и `Host` равными `cdn.example.com` — либо задайте его сразу при установке через `--cdn-address`.

### Пошаговая настройка на примере Yandex Cloud CDN

Зону DNS можно оставить у текущего провайдера (например, Cloudflare) — переносить корневой домен или `--domain` не нужно.

1. **DNS-записи:**
   - основной домен `--domain` (`node.example.com`) оставьте прямой **A-записью** на IP VM (`203.0.113.20`, в Cloudflare — **DNS only / серое облако**);
   - для `--cdn-domain` (`cdn.example.com`) создайте **CNAME** на выданный Yandex Cloud CDN адрес вида `<id>.topology.gslb.yccdn.ru` (в Cloudflare — **DNS only / серое облако**).
2. **Настройки ресурса в Yandex Cloud CDN:**
   - **Группа источников (origin):** IP вашей VM (`203.0.113.20`) или `node.example.com`, стандартные порты `80`/`443`;
   - **Протокол взаимодействия с источником:** **`Как у клиента`** (`MATCH`) — HTTP-запросы (включая `/.well-known/acme-challenge/` для `certbot` и автопродления) пойдут на `:80`, а HTTPS-трафик XHTTP — на `:443`. При такой настройке переключать CNAME на временную A-запись при выпуске и продлении origin-сертификата не требуется *(если выбрать «Только HTTPS», для HTTP-01 придётся каждый раз временно менять CNAME на A-запись либо использовать DNS-01)*;
   - **Заголовок `Host`:** пересылать исходный (или явно `cdn.example.com`);
   - **Редирект HTTP → HTTPS на стороне CDN:** выключен (nginx на VM сам отдаёт `/.well-known/acme-challenge/` по HTTP и редиректит остальное на HTTPS);
   - **Кэширование:** выключено (не кэшировать ответы и не вырезать заголовки/query/cookie, иначе `GET`-пакеты XHTTP будут кэшироваться или ломаться);
   - **Методы запросов клиентов:** `GET`, `HEAD`, `OPTIONS` (плюс `POST`, если он разблокирован — см. ниже).
3. **SSL-сертификат на стороне CDN (Yandex Certificate Manager):**
   - В консоли Yandex Cloud откройте **Certificate Manager** в **том же каталоге (folder)**, что и CDN-ресурс, и создайте сертификат **Let's Encrypt** для `cdn.example.com` с проверкой прав по **DNS**;
   - Добавьте у вашего DNS-провайдера рекомендованную **CNAME**-запись `_acme-challenge.<subdomain>` → `<id>.cm.yandexcloud.net` (в Cloudflare — **DNS only / серое облако**; CNAME лучше TXT, т.к. Certificate Manager сможет продлевать сертификат автоматически);
   - Дождитесь статуса **`Issued` (Выдан)**, затем в настройках CDN-ресурса (**HTTPS / Сертификат**) выберите **Сертификат из Certificate Manager**, укажите созданный сертификат и сохраните;
   - Раскатка сертификата на edge-узлы занимает **до 15 минут** (до этого CDN отдаёт дефолтный `*.yccdn.cloud.yandex.net`). Проверьте готовность командой `curl -I https://cdn.example.com/` — должен вернуться `HTTP/2 200` без ошибки SSL.
4. **Особенности HTTP-методов (`POST` vs только `GET`/`HEAD`/`OPTIONS`):**
   - **Если доступен `POST`:** по умолчанию в Yandex Cloud CDN методы `POST`, `PUT`, `PATCH`, `DELETE` заблокированы на уровне аккаунта (`405 Not Allowed`) и открываются по запросу в техподдержку Yandex Cloud (после чего включаются во вкладке **HTTP-заголовки и методы → Методы запросов клиентов** или `yc cdn resource update <ID> --allowed-http-methods GET,HEAD,OPTIONS,POST`). С включённым `POST` работает стандартный конфиг установщика (`mode: packet-up`, тело в `POST`) без правок.
   - **Если доступны только `GET`, `HEAD`, `OPTIONS` (из коробки):** Yandex Cloud CDN возвращает `413 Payload Too Large` на `GET` с телом запроса, поэтому uplink нужно переключить на `GET` с передачей чанков в заголовках (`header`) или куках (`cookie`):
     - в `streamSettings.xhttpSettings` инбаунда `VLESS XHTTP CDN` задайте:
       ```json
       {
         "mode": "packet-up",
         "uplinkHTTPMethod": "GET",
         "uplinkDataPlacement": "header",
         "uplinkDataKey": "X-Data",
         "uplinkChunkSize": 4096,
         "scMaxEachPostBytes": "8192",
         "serverMaxHeaderBytes": 65536,
         "xmux": {
           "hKeepAlivePeriod": 10,
           "hMaxRequestTimes": "600-900"
         }
       }
       ```
       *(метод `GET` в Xray-core разрешён только при `mode: "packet-up"`; при проблемах с заголовками можно заменить `uplinkDataPlacement` на `"cookie"`)*;
     - в `server`-блоке nginx для `cdn.example.com` увеличьте буферы заголовков, иначе nginx отклонит крупные `GET`-заголовки (`400`/`414`):
       ```nginx
       client_header_buffer_size 16k;
       large_client_header_buffers 8 64k;
       ```
     - `3x-ui v3.6.0` автоматически пробрасывает `uplinkHTTPMethod`, `uplinkDataPlacement`, `uplinkDataKey`, `uplinkChunkSize`, `scMaxEachPostBytes` и `xmux` в параметр `extra` ссылки подписки. Учтите, что передача uplink через заголовки даёт меньшую скорость отдачи из-за лимита размера заголовков и требует современный Xray-клиент.

### Какие ещё CDN подходят

Схема `VLESS + XHTTP (packet-up) + TLS + mlkem768x25519plus` работает с любым CDN, который умеет проксировать `HTTPS` origin без кэширования и буферизации — с `GET`+`POST` напрямую либо только с `GET` через `uplinkHTTPMethod: "GET"` и `uplinkDataPlacement: "header"`/`"cookie"`. На любом CDN для стабильной работы долгих соединений и стримов (SSE и т. п.) рекомендуется также увеличить origin read timeout (кастомный таймаут чтения с origin) до максимально доступного значения:

**Зарубежные CDN** *(скрывают IP вашей VPS от локального провайдера; не входят в жёсткие мобильные белые списки РФ)*:
- **Gcore CDN** — есть бесплатный тариф до 1 TB/мес (PAYG сверх лимита), настраивается по шагам выше;
- **BunnyCDN** — оплата по трафику, поддержка HTTP/2 и кастомного origin SNI;
- **Fastly** — есть бесплатный developer tier (требуется зарубежная карта);
- **AWS CloudFront** — широкий пул edge-узлов, требуется зарубежная карта;
- **Cloudflare** — настройка `SSL/TLS → Full (Strict)` и оранжевое облако на `cdn.example.com`; учтите, что в РФ подсети Cloudflare массово режутся ТСПУ (обрыв/таймаут на ~16 КБ).

**Российские CDN** *(вариант только если нужен обход жёстких мобильных белых списков РФ; требуют российский аккаунт/биллинг, что связывает ваш аккаунт с origin IP, и формально нарушают ToS CDN про статический контент)*:
- **Yandex Cloud CDN** — см. пошаговую настройку выше (включая работу без `POST` через `GET`/заголовки);
- **VK Cloud CDN**;
- **EdgeЦентр**;
- **NGENIX**.

## Откат и восстановление

Если SSH-переход не подтверждён, через 10 минут systemd-таймер
`proxy-bootstrap-rollback.timer` восстановит исходный `sshd_config`, вернёт
состояние `ssh.socket`/`ssh.service`, отключит `fail2ban` и удалит таблицу
`inet proxy_bootstrap`. Ручной откат (до коммита):

```bash
sudo bash /var/lib/proxy-bootstrap/rollback.sh
```

Управление сервером после установки: `sudo x-ui`.

## Проверки

```bash
bash -n ./deploy-proxy.sh
python3 -m py_compile ./deploy_proxy.py ./test_deploy.py ./integration_check.py
python3 -m unittest discover -s . -p 'test_*.py' -v
```

Контейнерная интеграционная проверка (`integration_check.py` + `research/Dockerfile`,
требует запущенный Docker daemon):

```bash
docker build -t proxy-bootstrap-check:local -f research/Dockerfile research
docker run --rm --dns 1.1.1.1 --dns 8.8.8.8 --cap-add NET_ADMIN \
  --network bridge -v "$PWD:/work:ro" proxy-bootstrap-check:local
```

В `integration_check.py` проверяются: реальный 3x-ui v3.6.0 + Xray, локальный
nginx self-steal с ECDSA-сертификатом `<3500B`, создание второго клиента через
`panel/api/clients/add` (`tgId: 0`), HTTPS `200` через `:443` для сайта/панели/подписок,
реальный HTTPS через `VLESS + XHTTP + REALITY + mlkem768x25519plus`, fail-closed
SOCKS5 для TCP/UDP, исключение YouTube → `direct` и наличие правила
`TCP 22 (SSH) → direct` в шаблоне и runtime-конфиге.
