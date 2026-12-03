"""
CTFtime Discord Bot
-------------------
Posts upcoming CTF notifications from ctftime.org to a Discord channel
and provides slash commands to browse events.

Commands:
  /upcoming [limit]   - next upcoming CTFs
  /thisweek           - CTFs starting in the next 7 days
  /now                - CTFs running right now
  /ctf <id>           - details of one CTF (use the ID shown in embeds)
  /top [year]         - CTFtime global top teams
  /setchannel         - (admin) set channel for automatic notifications
  /setrole [role]     - (admin) role to ping on notifications (omit to clear)
  /status             - show current notification settings
  /stopnotify         - (admin) disable automatic notifications

Security news (see news.py): /setnewschannel, /setnewsrole, /stopnews,
  /newssources, /togglesource, /setcvescore, /news, /cve
"""

import os
import copy
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import aiohttp
import discord
from discord import app_commands
from discord.ext import tasks
from dotenv import load_dotenv

import news

load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")
CHECK_INTERVAL_MIN = int(os.getenv("CHECK_INTERVAL_MIN", "30"))
DATA_FILE = Path(os.getenv("DATA_FILE", "data.json"))

API = "https://ctftime.org/api/v1"
# CTFtime blocks requests without a custom User-Agent
HEADERS = {"User-Agent": "ctftime-discord-bot/1.0 (+https://ctftime.org)"}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ctfbot")


# ----------------------------------------------------------------------------
# Persistent storage (simple JSON file)
# ----------------------------------------------------------------------------
class Store:
    def __init__(self, path: Path):
        self.path = path
        self.data = {"guilds": {}}
        if path.exists():
            try:
                self.data = json.loads(path.read_text())
            except Exception:
                log.exception("Could not read %s, starting fresh", path)

    def save(self):
        self.path.write_text(json.dumps(self.data, indent=2))

    DEFAULT_GUILD = {
        # CTF notifications
        "channel_id": None, "role_id": None, "sent": [],
        # security news
        "news_channel_id": None, "news_role_id": None,
        "news_sources": None,      # None = all sources enabled
        "news_seen": {}, "cve_min_cvss": None,
    }

    def guild(self, gid: int) -> dict:
        g = self.data["guilds"].setdefault(str(gid), {})
        for k, v in self.DEFAULT_GUILD.items():
            if k not in g:
                g[k] = copy.deepcopy(v)
        return g


store = Store(DATA_FILE)


# ----------------------------------------------------------------------------
# CTFtime API helpers
# ----------------------------------------------------------------------------
class CTFtime:
    def __init__(self):
        self.session: Optional[aiohttp.ClientSession] = None

    async def start(self):
        self.session = aiohttp.ClientSession(
            headers=HEADERS, timeout=aiohttp.ClientTimeout(total=20)
        )

    async def close(self):
        if self.session:
            await self.session.close()

    async def _get(self, path: str, **params):
        async with self.session.get(f"{API}{path}", params=params) as r:
            r.raise_for_status()
            return await r.json()

    async def events(self, start: datetime, finish: datetime, limit: int = 100):
        return await self._get(
            "/events/",
            limit=limit,
            start=int(start.timestamp()),
            finish=int(finish.timestamp()),
        )

    async def event(self, event_id: int):
        return await self._get(f"/events/{event_id}/")

    async def top(self, year: int):
        data = await self._get(f"/top/{year}/")
        return data.get(str(year), [])


ctftime = CTFtime()


def parse_dt(s: str) -> datetime:
    return datetime.fromisoformat(s).astimezone(timezone.utc)


def ts(dt: datetime, style: str = "F") -> str:
    """Discord timestamp - shown in each viewer's own timezone."""
    return f"<t:{int(dt.timestamp())}:{style}>"


def build_embed(ev: dict, title_prefix: str = "", color=discord.Color.blurple()) -> discord.Embed:
    start, finish = parse_dt(ev["start"]), parse_dt(ev["finish"])
    dur = ev.get("duration") or {}
    duration = f"{dur.get('days', 0)}d {dur.get('hours', 0)}h"

    desc = (ev.get("description") or "").strip()
    if len(desc) > 300:
        desc = desc[:297] + "..."

    e = discord.Embed(
        title=f"{title_prefix}{ev['title']}",
        url=ev.get("ctftime_url"),
        description=desc or None,
        color=color,
    )
    e.add_field(name="Starts", value=f"{ts(start)}\n({ts(start, 'R')})", inline=True)
    e.add_field(name="Ends", value=f"{ts(finish)}\n({ts(finish, 'R')})", inline=True)
    e.add_field(name="Duration", value=duration, inline=True)
    e.add_field(name="Format", value=ev.get("format") or "N/A", inline=True)
    e.add_field(name="Weight", value=str(ev.get("weight", "N/A")), inline=True)
    e.add_field(
        name="Location",
        value=(ev.get("location") or "On-site") if ev.get("onsite") else "Online",
        inline=True,
    )
    if ev.get("restrictions"):
        e.add_field(name="Restrictions", value=ev["restrictions"], inline=True)
    orgs = ", ".join(o["name"] for o in ev.get("organizers", [])) or "N/A"
    e.add_field(name="Organizers", value=orgs, inline=True)
    if ev.get("url"):
        e.add_field(name="Website", value=ev["url"], inline=False)
    if ev.get("logo"):
        e.set_thumbnail(url=ev["logo"])
    e.set_footer(text=f"CTFtime ID: {ev['id']} • ctftime.org")
    return e


def summary_embed(title: str, events: list, color=discord.Color.green()) -> discord.Embed:
    e = discord.Embed(title=title, color=color)
    if not events:
        e.description = "No CTFs found."
        return e
    for ev in events[:25]:
        start, finish = parse_dt(ev["start"]), parse_dt(ev["finish"])
        e.add_field(
            name=f"{ev['title']}  (ID {ev['id']})",
            value=(
                f"{ts(start, 'f')} → {ts(finish, 'f')}\n"
                f"{ev.get('format', 'N/A')} • weight {ev.get('weight', 'N/A')} • "
                f"[CTFtime]({ev.get('ctftime_url')})"
            ),
            inline=False,
        )
    e.set_footer(text="Use /ctf <id> for full details")
    return e


# ----------------------------------------------------------------------------
# Bot
# ----------------------------------------------------------------------------
class CTFBot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.tree = app_commands.CommandTree(self)

    async def setup_hook(self):
        await ctftime.start()
        await news.setup(self, store)   # registers news commands + background loops
        await self.tree.sync()
        notifier.change_interval(minutes=CHECK_INTERVAL_MIN)
        notifier.start()

    async def close(self):
        await ctftime.close()
        await news.close()
        await super().close()

    async def on_ready(self):
        log.info("Logged in as %s (%s guilds)", self.user, len(self.guilds))
        await self.change_presence(
            activity=discord.Activity(type=discord.ActivityType.watching, name="CTFtime | /upcoming")
        )


bot = CTFBot()


# ----------------------------------------------------------------------------
# Automatic notifications
# ----------------------------------------------------------------------------
@tasks.loop(minutes=30)
async def notifier():
    now = datetime.now(timezone.utc)
    try:
        events = await ctftime.events(now, now + timedelta(days=30))
    except Exception:
        log.exception("Failed to fetch events")
        return

    for gid, cfg in list(store.data["guilds"].items()):
        if not cfg.get("channel_id"):
            continue
        channel = bot.get_channel(cfg["channel_id"])
        if channel is None:
            continue

        sent = set(cfg["sent"])
        ping = f"<@&{cfg['role_id']}> " if cfg.get("role_id") else ""
        allowed = discord.AllowedMentions(roles=True)

        for ev in events:
            eid = ev["id"]
            start = parse_dt(ev["start"])
            until = start - now
            if until <= timedelta(0):
                continue

            notes = []  # (key, prefix, color)
            if f"{eid}:1h" not in sent and until <= timedelta(hours=1):
                notes.append(("1h", "⏰ Starting within 1 hour: ", discord.Color.red()))
                sent.add(f"{eid}:24h")  # skip the late 24h reminder
                sent.add(f"{eid}:new")
            elif f"{eid}:24h" not in sent and until <= timedelta(hours=24):
                notes.append(("24h", "📅 Starting within 24 hours: ", discord.Color.orange()))
                sent.add(f"{eid}:new")
            elif f"{eid}:new" not in sent:
                notes.append(("new", "🆕 New CTF: ", discord.Color.blurple()))

            for key, prefix, color in notes:
                try:
                    await channel.send(
                        content=ping or None,
                        embed=build_embed(ev, prefix, color),
                        allowed_mentions=allowed,
                    )
                except discord.HTTPException:
                    log.exception("Could not send to channel %s", channel.id)
                    continue
                sent.add(f"{eid}:{key}")

        cfg["sent"] = sorted(sent)

    store.save()


@notifier.before_loop
async def _wait_ready():
    await bot.wait_until_ready()


# ----------------------------------------------------------------------------
# Slash commands
# ----------------------------------------------------------------------------
@bot.tree.command(name="upcoming", description="Show upcoming CTFs")
@app_commands.describe(limit="How many to show (1-15)")
async def upcoming(interaction: discord.Interaction, limit: app_commands.Range[int, 1, 15] = 5):
    await interaction.response.defer()
    now = datetime.now(timezone.utc)
    try:
        events = await ctftime.events(now, now + timedelta(days=90), limit=limit)
    except Exception:
        log.exception("upcoming failed")
        return await interaction.followup.send("❌ Could not reach CTFtime. Try again later.")
    await interaction.followup.send(embed=summary_embed("📅 Upcoming CTFs", events))


@bot.tree.command(name="thisweek", description="CTFs starting in the next 7 days")
async def thisweek(interaction: discord.Interaction):
    await interaction.response.defer()
    now = datetime.now(timezone.utc)
    try:
        events = await ctftime.events(now, now + timedelta(days=7))
    except Exception:
        log.exception("thisweek failed")
        return await interaction.followup.send("❌ Could not reach CTFtime. Try again later.")
    await interaction.followup.send(embed=summary_embed("🗓️ CTFs this week", events, discord.Color.gold()))


@bot.tree.command(name="now", description="CTFs running right now")
async def running(interaction: discord.Interaction):
    await interaction.response.defer()
    now = datetime.now(timezone.utc)
    try:
        events = await ctftime.events(now - timedelta(days=14), now)
    except Exception:
        log.exception("now failed")
        return await interaction.followup.send("❌ Could not reach CTFtime. Try again later.")
    events = [e for e in events if parse_dt(e["finish"]) > now]
    await interaction.followup.send(embed=summary_embed("🔥 Running now", events, discord.Color.red()))


@bot.tree.command(name="ctf", description="Details for a CTF by its CTFtime ID")
@app_commands.describe(event_id="CTFtime event ID (shown in the embeds)")
async def ctf(interaction: discord.Interaction, event_id: int):
    await interaction.response.defer()
    try:
        ev = await ctftime.event(event_id)
    except aiohttp.ClientResponseError as exc:
        msg = "CTF not found." if exc.status == 404 else "CTFtime returned an error."
        return await interaction.followup.send(f"❌ {msg}")
    except Exception:
        log.exception("ctf failed")
        return await interaction.followup.send("❌ Could not reach CTFtime. Try again later.")
    await interaction.followup.send(embed=build_embed(ev))


@bot.tree.command(name="top", description="CTFtime global top teams")
@app_commands.describe(year="Year (default: current)")
async def top(interaction: discord.Interaction, year: Optional[int] = None):
    await interaction.response.defer()
    year = year or datetime.now(timezone.utc).year
    try:
        teams = await ctftime.top(year)
    except Exception:
        log.exception("top failed")
        return await interaction.followup.send("❌ Could not fetch rankings.")
    if not teams:
        return await interaction.followup.send(f"No rankings found for {year}.")
    lines = [
        f"**{i}.** {t['team_name']} — {float(t['points']):.2f} pts"
        for i, t in enumerate(teams[:10], 1)
    ]
    e = discord.Embed(title=f"🏆 CTFtime Top 10 — {year}", description="\n".join(lines), color=discord.Color.gold())
    await interaction.followup.send(embed=e)


# ---- admin commands ---------------------------------------------------------
admin_only = app_commands.checks.has_permissions(manage_guild=True)


@bot.tree.command(name="setchannel", description="Set the channel for automatic CTF notifications")
@app_commands.describe(channel="Channel to post notifications in (default: this channel)")
@app_commands.guild_only()
@admin_only
async def setchannel(interaction: discord.Interaction, channel: Optional[discord.TextChannel] = None):
    await interaction.response.defer(ephemeral=True)
    channel = channel or interaction.channel
    perms = channel.permissions_for(interaction.guild.me)
    if not (perms.send_messages and perms.embed_links):
        return await interaction.followup.send(
            f"❌ I need **Send Messages** and **Embed Links** in {channel.mention}.", ephemeral=True
        )

    cfg = store.guild(interaction.guild_id)
    cfg["channel_id"] = channel.id

    # Baseline: mark currently-listed CTFs as "new-seen" so we don't spam old ones.
    try:
        now = datetime.now(timezone.utc)
        for ev in await ctftime.events(now, now + timedelta(days=30)):
            cfg["sent"].append(f"{ev['id']}:new")
        cfg["sent"] = sorted(set(cfg["sent"]))
    except Exception:
        log.exception("baseline failed")
    store.save()

    await interaction.followup.send(
        f"✅ Notifications will be posted in {channel.mention}.\n"
        "You'll get alerts for **new CTFs**, **24h** and **1h** before start.",
        ephemeral=True,
    )


@bot.tree.command(name="setrole", description="Set a role to ping on notifications (leave empty to clear)")
@app_commands.guild_only()
@admin_only
async def setrole(interaction: discord.Interaction, role: Optional[discord.Role] = None):
    cfg = store.guild(interaction.guild_id)
    cfg["role_id"] = role.id if role else None
    store.save()
    msg = f"✅ Will ping {role.mention}." if role else "✅ Role ping cleared."
    await interaction.response.send_message(msg, ephemeral=True, allowed_mentions=discord.AllowedMentions.none())


@bot.tree.command(name="stopnotify", description="Disable automatic CTF notifications")
@app_commands.guild_only()
@admin_only
async def stopnotify(interaction: discord.Interaction):
    store.guild(interaction.guild_id)["channel_id"] = None
    store.save()
    await interaction.response.send_message("🔕 Automatic notifications disabled.", ephemeral=True)


@bot.tree.command(name="status", description="Show notification settings for this server")
@app_commands.guild_only()
async def status(interaction: discord.Interaction):
    cfg = store.guild(interaction.guild_id)
    ch = f"<#{cfg['channel_id']}>" if cfg["channel_id"] else "not set"
    role = f"<@&{cfg['role_id']}>" if cfg["role_id"] else "none"
    news_ch = f"<#{cfg['news_channel_id']}>" if cfg["news_channel_id"] else "not set"
    await interaction.response.send_message(
        f"**CTF channel:** {ch}\n**CTF ping role:** {role}\n**CTF check interval:** every {CHECK_INTERVAL_MIN} min\n"
        f"**News channel:** {news_ch}  (details: `/newssources`)",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@bot.tree.error
async def on_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    if isinstance(error, app_commands.MissingPermissions):
        msg = "❌ You need the **Manage Server** permission to use this command."
    else:
        log.exception("Command error", exc_info=error)
        msg = "❌ Something went wrong."
    if interaction.response.is_done():
        await interaction.followup.send(msg, ephemeral=True)
    else:
        await interaction.response.send_message(msg, ephemeral=True)


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("Set DISCORD_TOKEN in your .env file")
    bot.run(TOKEN)
