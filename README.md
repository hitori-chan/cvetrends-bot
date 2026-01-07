# CVE Trends Bot

A Telegram bot that monitors trending CVEs from [cvemon.intruder.io](https://cvemon.intruder.io) and posts them to your channel every 5 minutes.

## Features

- Automated CVE monitoring every 5 minutes
- CVSS scores from MITRE API (v4.0/v3.1/v3.0/v2.0)
- Published dates from MITRE
- Duplicate prevention with persistent storage
- 5 retries with exponential backoff

## Setup

```bash
git clone https://github.com/hitori-chan/cvetrends-bot.git
cd cvetrends-bot
cp .env.example .env
```

Edit `.env`:
```env
TELEGRAM_BOT_TOKEN=your_bot_token_here
TELEGRAM_CHANNEL_ID=@your_channel
```

Get bot token from [@BotFather](https://t.me/BotFather) and add bot as admin to your channel.

## Run

```bash
docker compose up -d
```

## Message Format

```
CVE-2025-14847 (https://cvemon.intruder.io/cves/CVE-2025-14847)
CVSS: 8.7
Published: 2025-12-19
Mismatched length fields in Zlib compressed protocol headers may allow a read of uninitialized heap memory by an unauthenticated client. This issue affects all MongoDB Server v7.0 prior to 7.0.28 versions, MongoDB Server v8.0 versions prior to 8.0.17, MongoDB Server v8.2 ...
```

## License

MIT
