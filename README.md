# CTFtime Discord Bot

## Setup
1. Create an app at https://discord.com/developers/applications -> **Bot** -> copy the token.
2. Invite it with the scopes `bot` + `applications.commands` and permissions
   *View Channels, Send Messages, Embed Links, Mention Roles*.
3. Install and run:
   ```
   pip install -r requirements.txt
   cp .env.example .env     # put your token inside
   python bot.py
   ```
4. In your server run `/setchannel` (needs Manage Server), optionally `/setrole @CTF`.

## Commands
| Command | Description |
|---|---|
| `/upcoming [limit]` | Next upcoming CTFs |
| `/thisweek` | CTFs starting in the next 7 days |
| `/now` | CTFs running right now |
| `/ctf <id>` | Full details of one CTF |
| `/top [year]` | CTFtime global top 10 teams |
| `/setchannel [channel]` | Set notification channel (admin) |
| `/setrole [role]` | Role to ping (admin) |
| `/stopnotify` | Disable notifications (admin) |
| `/status` | Show settings |

## Automatic notifications
Every 30 min the bot checks CTFtime and posts: 🆕 new CTF, 📅 24h reminder, ⏰ 1h reminder.
Times use Discord timestamps, so everyone sees them in their own timezone (IST for you).
