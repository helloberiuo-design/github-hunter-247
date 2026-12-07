# Telegram setup (free, about 5 minutes, works from a Redmi 8)

## 1. Create a bot
1. Open Telegram and search for **@BotFather**.
2. Send `/newbot`, pick a name and a username ending in `bot`.
3. BotFather replies with a **bot token** like `123456:ABC...`. Keep it secret.

## 2. Get your chat ID
1. Open your new bot in Telegram and press **Start** (send any message, e.g. `hi`).
2. In a phone browser, open this URL (replace `<TOKEN>` with your token):
   `https://api.telegram.org/bot<TOKEN>/getUpdates`
3. Find `"chat":{"id": 123456789, ...}`. That number is your **chat ID**.
   - If the list is empty, send another message to the bot and reload.

## 3. Save both values as GitHub Secrets
1. Open your GitHub repository → **Settings** → **Secrets and variables** → **Actions**.
2. Click **New repository secret** and add:
   - `TELEGRAM_BOT_TOKEN` = the token from BotFather
   - `TELEGRAM_CHAT_ID` = the chat ID number
3. Never paste these values into code, chat, or screenshots.

## 4. Test it
1. Go to the **Actions** tab → **GitHub Hunter daily summary** → **Run workflow**.
2. Within about a minute you should receive a Telegram message starting with `DAILY SUMMARY`.
3. If nothing arrives, open the run's logs. `Telegram returned HTTP 401` means a wrong bot token. `HTTP 400` usually means a wrong chat ID.

## Notes
- Without these secrets the system still runs. Notifications are saved to `logs/outbox.txt` (uploaded as a run artifact) and are sent later once the secrets exist.
- Telegram messages are plain text, so there is no Markdown escaping to break.
