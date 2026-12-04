# Adarga — Бърз старт (BG)

## 1. Инсталация за 2 минути

Свържи се по SSH към VPS-а от администраторския си адрес (Adarga ще заключи активната ти SSH сесия в постоянния whitelist) и стартирай:

```bash
sudo ./deploy/install.sh ./bin/adarga
```

Инсталаторът автоматично:
- засича дистрибуцията, ядрото и нужните capabilities (`CAP_BPF`/`CAP_PERFMON` за ядра >= 5.8 или `CAP_SYS_ADMIN` за по-стари);
- инсталира статичния binary `/usr/local/bin/adarga`, hardened `systemd` unit и `logrotate`;
- записва активната ти SSH сесия в `/var/lib/adarga/adarga.db`;
- стартира `adarga.service` рано при boot (преди Docker/game/web услугите).

## 2. Настройка на Discord известия

Отвори `/etc/adarga/config.json` (права `0600`) и добави webhook URL-ите си:

```json
{
  "discord": {
    "critical_url": "https://discord.com/api/webhooks/...",
    "warning_url": "https://discord.com/api/webhooks/...",
    "info_url": "https://discord.com/api/webhooks/..."
  }
}
```

Рестартирай и тествай каналите:

```bash
sudo systemctl restart adarga
sudo adarga notify test
```

*(Достатъчен е и само `critical_url` — останалите канали ще ползват него като fallback.)*

## 3. Проверка на състоянието

```bash
sudo adarga status        # режим на capture, firewall backend, активни банове
sudo adarga discover      # открити услуги, Docker/Pterodactyl контейнери, логове
sudo adarga whitelist list
sudo adarga incidents     # скорошни инциденти и .pcap форензика
```

## 4. Спешно спиране и възстановяване

Ако някога искаш мигновено да свалиш всички правила на Adarga (без да пипаш Docker/UFW):

```bash
sudo adarga panic
```

Командата работи дори ако демонът е спрял, и оставя защитата изключена след рестарт докато не пуснеш изрично:

```bash
sudo adarga resume
```

За външен **dead man's switch** (известие, ако самият VPS падне), виж [docs/heartbeat.md](heartbeat.md).
