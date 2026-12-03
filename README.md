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
5. Then in Discord (needs *Manage Server*):
- `/setchannel #ctf-alerts`      -> CTF notifications
- `/setnewschannel #sec-news`    -> security news (separate channel)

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

## News commands
| Command | Description |
|---|---|
| `/setnewschannel [channel]` | (admin) channel for news posts |
| `/setnewsrole [role]` | (admin) optional role to ping |
| `/stopnews` | (admin) stop automatic news |
| `/newssources` | show enabled sources and settings |
| `/togglesource <source>` | (admin) turn one source on/off |
| `/setcvescore <0-10>` | (admin) minimum CVSS for CVE posts (default 9.0) |
| `/news [source] [limit]` | latest headlines on demand |
| `/cve <CVE-ID>` | look up one CVE record |


## News sources
The Hacker News, BleepingComputer, Dark Reading, HackerOne Blog, CVE.org,
PortSwigger Research, SecurityWeek, Bugcrowd Blog.

- Most use the site's RSS feed (checked every 15 min).
- **HackerOne** has no feed that I could confirm, so the bot tries likely feed URLs
  and falls back to reading the blog page itself.
- **CVE.org** has no RSS feed and its site needs JavaScript, so the bot reads the
  CVE Program's official data on GitHub (`cvelistV5`) every 5 min and posts new
  CVEs scored at or above the CVSS threshold (default 9.0 = critical). Records
  that have no CVSS score yet are skipped. Lower it with `/setcvescore 7`.
- When you run `/setnewschannel` (or enable a source) the current articles are
  recorded silently, so only *new* articles are posted. At most 5 posts per
  source per check, to avoid floods.

If a site blocks the bot or changes its feed, check the console log
(`news fetch failed ...`) and edit the `SOURCES` table at the top of `news.py`.


## Automatic notifications
Every 30 min the bot checks CTFtime and posts: 🆕 new CTF, 📅 24h reminder, ⏰ 1h reminder.
Times use Discord timestamps, so everyone sees them in their own timezone (IST for you).
