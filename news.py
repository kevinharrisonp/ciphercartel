"""
Cyber-security news module for the Cipher Cartel bot
----------------------------------------------------
Posts new articles from security news sites to a SEPARATE Discord channel
(not the CTF channel).

Sources:
  thehackernews, bleepingcomputer, darkreading, hackerone, cve,
  portswigger, securityweek, bugcrowd

Commands added:
  /setnewschannel [channel]   (admin) channel for news posts
  /setnewsrole [role]         (admin) optional role to ping for news
  /stopnews                   (admin) turn news posting off
  /newssources                show which sources are on/off
  /togglesource <source>      (admin) turn one source on/off
  /setcvescore <0-10>         (admin) minimum CVSS score for CVE posts
  /news [source] [limit]      latest headlines on demand
  /cve <CVE-ID>               look up a single CVE record
"""

import os
import re
import asyncio
import logging
from calendar import timegm
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urljoin

import aiohttp
import discord
import feedparser
from bs4 import BeautifulSoup
from discord import app_commands
from discord.ext import tasks

log = logging.getLogger("ctfbot.news")

NEWS_INTERVAL_MIN = int(os.getenv("NEWS_INTERVAL_MIN", "15"))
CVE_INTERVAL_MIN = int(os.getenv("CVE_INTERVAL_MIN", "5"))
CVE_MIN_CVSS = float(os.getenv("CVE_MIN_CVSS", "9.0"))
MAX_POSTS_PER_SOURCE = int(os.getenv("NEWS_MAX_POSTS_PER_CYCLE", "5"))
SEEN_LIMIT = 300

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; CipherCartelBot/1.0)",
    "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/html;q=0.8, */*;q=0.5",
}

CVE_DELTA_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json"
CVE_RECORD_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"

# ----------------------------------------------------------------------------
# Sources. Each source tries its feed URLs in order, then an optional HTML
# scrape (for sites that have no RSS feed).
# ----------------------------------------------------------------------------
SOURCES = {
    "thehackernews": {
        "name": "The Hacker News", "emoji": "📰", "color": 0x2E8B57,
        "site": "https://thehackernews.com/",
        "feeds": ["https://feeds.feedburner.com/TheHackersNews"],
    },
    "bleepingcomputer": {
        "name": "BleepingComputer", "emoji": "💻", "color": 0x1E90FF,
        "site": "https://www.bleepingcomputer.com/",
        "feeds": ["https://www.bleepingcomputer.com/feed/"],
    },
    "darkreading": {
        "name": "Dark Reading", "emoji": "🕶️", "color": 0x36393F,
        "site": "https://www.darkreading.com/",
        "feeds": ["https://www.darkreading.com/rss.xml"],
    },
    "hackerone": {
        "name": "HackerOne Blog", "emoji": "🐞", "color": 0xFF4B4B,
        "site": "https://www.hackerone.com/blog",
        "feeds": ["https://www.hackerone.com/blog.rss", "https://www.hackerone.com/rss.xml"],
        "html": {
            "url": "https://www.hackerone.com/blog",
            "pattern": r"^https://www\.hackerone\.com/blog/(?!topic/)[^/?#]+$",
        },
    },
    "cve": {
        "name": "CVE.org", "emoji": "🚨", "color": 0xE74C3C,
        "site": "https://www.cve.org/",
        "feeds": [],  # special handling (CVE Program GitHub data), see cve_cycle()
    },
    "portswigger": {
        "name": "PortSwigger Research", "emoji": "🔬", "color": 0xFF6633,
        "site": "https://portswigger.net/research",
        "feeds": ["https://portswigger.net/research/rss"],
    },
    "securityweek": {
        "name": "SecurityWeek", "emoji": "🛡️", "color": 0x0B5394,
        "site": "https://www.securityweek.com/",
        "feeds": ["https://feeds.feedburner.com/securityweek", "https://www.securityweek.com/feed/"],
    },
    "bugcrowd": {
        "name": "Bugcrowd Blog", "emoji": "👥", "color": 0xF26822,
        "site": "https://www.bugcrowd.com/blog/",
        "feeds": ["https://www.bugcrowd.com/blog/feed/"],
    },
}

SOURCE_CHOICES = [app_commands.Choice(name=v["name"], value=k) for k, v in SOURCES.items()]
NEWS_CHOICES = [c for c in SOURCE_CHOICES if c.value != "cve"]

_bot: Optional[discord.Client] = None
_store = None
_session: Optional[aiohttp.ClientSession] = None
_cve_cache: dict = {}


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def clean_text(html: str, limit: int = 350) -> str:
    if not html:
        return ""
    text = BeautifulSoup(html, "html.parser").get_text(" ", strip=True)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def trunc(s: str, n: int) -> str:
    s = s or ""
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


async def get_text(url: str) -> str:
    async with _session.get(url) as r:
        r.raise_for_status()
        return await r.text(errors="replace")


async def get_json(url: str):
    async with _session.get(url) as r:
        r.raise_for_status()
        return await r.json(content_type=None)


def enabled_sources(cfg: dict) -> list:
    chosen = cfg.get("news_sources")
    if chosen is None:
        return list(SOURCES)
    return [s for s in chosen if s in SOURCES]


# ----------------------------------------------------------------------------
# RSS / HTML fetching
# ----------------------------------------------------------------------------
def _entry_image(entry) -> Optional[str]:
    for key in ("media_content", "media_thumbnail"):
        for m in entry.get(key, []) or []:
            if m.get("url"):
                return m["url"]
    for link in entry.get("links", []) or []:
        if link.get("rel") == "enclosure" and str(link.get("type", "")).startswith("image"):
            return link.get("href")
    blobs = [entry.get("summary", "")] + [c.get("value", "") for c in entry.get("content", []) or []]
    for blob in blobs:
        m = re.search(r'<img[^>]+src=["\']([^"\']+)', blob or "")
        if m and m.group(1).startswith("http"):
            return m.group(1)
    return None


def parse_feed(text: str) -> list:
    parsed = feedparser.parse(text)
    if not parsed.entries:
        raise ValueError("no entries in feed")
    items = []
    for e in parsed.entries:
        link = e.get("link")
        title = clean_text(e.get("title", ""), 250)
        if not link or not title:
            continue
        ts_struct = e.get("published_parsed") or e.get("updated_parsed")
        published = datetime.fromtimestamp(timegm(ts_struct), tz=timezone.utc) if ts_struct else None
        items.append({
            "id": e.get("id") or link,
            "title": title,
            "link": link,
            "summary": clean_text(e.get("summary", "")),
            "image": _entry_image(e),
            "published": published,
            "needs_enrich": False,
        })
    return items


def parse_html_listing(html: str, base: str, pattern: str) -> list:
    soup = BeautifulSoup(html, "html.parser")
    rx = re.compile(pattern)
    found: dict = {}
    for a in soup.find_all("a", href=True):
        url = urljoin(base, a["href"]).split("#")[0].split("?")[0]
        if not rx.match(url) or url in found:
            continue
        text = re.sub(r"\s+", " ", a.get_text(" ", strip=True))
        # skip image-card links, "Read Now" buttons, topic chips
        if len(text) < 20 or text.lower().startswith("image") or text.lower() in ("read now", "read more"):
            continue
        found[url] = {
            "id": url, "title": text, "link": url, "summary": "",
            "image": None, "published": None, "needs_enrich": True,
        }
    return list(found.values())


async def enrich_item(item: dict):
    """Fill in description/image/date from a page's Open Graph tags."""
    try:
        soup = BeautifulSoup(await get_text(item["link"]), "html.parser")

        def meta(prop):
            tag = soup.find("meta", attrs={"property": prop}) or soup.find("meta", attrs={"name": prop})
            return tag.get("content") if tag and tag.get("content") else None

        item["title"] = clean_text(meta("og:title") or item["title"], 250)
        item["summary"] = clean_text(meta("og:description") or item["summary"])
        item["image"] = meta("og:image") or item["image"]
        pub = meta("article:published_time")
        if pub:
            item["published"] = datetime.fromisoformat(pub.replace("Z", "+00:00"))
    except Exception:
        log.debug("enrich failed for %s", item["link"], exc_info=True)
    item["needs_enrich"] = False


async def fetch_source(key: str) -> list:
    src = SOURCES[key]
    last_err = None
    for url in src["feeds"]:
        try:
            return parse_feed(await get_text(url))
        except Exception as exc:
            last_err = exc
            log.info("[%s] feed %s failed: %s", key, url, exc)
    html = src.get("html")
    if html:
        try:
            items = parse_html_listing(await get_text(html["url"]), html["url"], html["pattern"])
            if items:
                return items
        except Exception as exc:
            last_err = exc
            log.info("[%s] html scrape failed: %s", key, exc)
    raise RuntimeError(f"{key}: all strategies failed ({last_err})")


def news_embed(key: str, item: dict) -> discord.Embed:
    src = SOURCES[key]
    e = discord.Embed(
        title=trunc(item["title"], 256),
        url=item["link"],
        description=item["summary"] or None,
        color=src["color"],
    )
    e.set_author(name=f"{src['emoji']} {src['name']}", url=src["site"])
    if item.get("image"):
        e.set_image(url=item["image"])
    if item.get("published"):
        e.timestamp = item["published"]
    e.set_footer(text="Cipher Cartel • Security News")
    return e


# ----------------------------------------------------------------------------
# CVE handling (CVE Program data on GitHub - CVE.org has no RSS feed)
# ----------------------------------------------------------------------------
CVE_ID_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$", re.I)


def cve_record_url(cve_id: str) -> Optional[str]:
    m = CVE_ID_RE.match(cve_id.strip())
    if not m:
        return None
    year, num = m.group(1), int(m.group(2))
    return CVE_RECORD_URL.format(year=year, bucket=num // 1000, cve=cve_id.upper())


def best_cvss(rec: dict):
    best = None
    containers = [rec.get("containers", {}).get("cna", {})] + list(rec.get("containers", {}).get("adp", []) or [])
    for c in containers:
        for metric in c.get("metrics", []) or []:
            for k, v in metric.items():
                if k.startswith("cvssV") and isinstance(v, dict) and "baseScore" in v:
                    score = float(v["baseScore"])
                    if best is None or score > best[0]:
                        best = (score, str(v.get("baseSeverity", "")).title(), v.get("vectorString", ""))
    return best


def parse_cve(rec: dict) -> Optional[dict]:
    meta = rec.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    cna = rec.get("containers", {}).get("cna", {})
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    if not desc and cna.get("descriptions"):
        desc = cna["descriptions"][0].get("value", "")
    affected = (cna.get("affected") or [{}])[0]
    score = best_cvss(rec)
    cve_id = meta["cveId"]
    return {
        "id": cve_id,
        "title": cna.get("title") or desc[:120] or cve_id,
        "desc": clean_text(desc, 500),
        "score": score[0] if score else None,
        "severity": score[1] if score else "Unrated",
        "vector": score[2] if score else "",
        "vendor": affected.get("vendor", "N/A"),
        "product": affected.get("product", "N/A"),
        "published": meta.get("datePublished"),
        "link": f"https://www.cve.org/CVERecord?id={cve_id}",
    }


SEVERITY_COLORS = {"Critical": 0x8B0000, "High": 0xE74C3C, "Medium": 0xF39C12, "Low": 0x2ECC71}


def cve_embed(info: dict) -> discord.Embed:
    e = discord.Embed(
        title=trunc(f"{info['id']}: {info['title']}", 256),
        url=info["link"],
        description=info["desc"] or None,
        color=SEVERITY_COLORS.get(info["severity"], 0x95A5A6),
    )
    score = f"{info['score']:.1f} ({info['severity']})" if info["score"] is not None else "Not scored yet"
    e.add_field(name="CVSS", value=score, inline=True)
    e.add_field(name="Vendor", value=trunc(str(info["vendor"]), 200), inline=True)
    e.add_field(name="Product", value=trunc(str(info["product"]), 200), inline=True)
    if info["vector"]:
        e.add_field(name="Vector", value=f"`{info['vector']}`", inline=False)
    e.set_author(name=f"{SOURCES['cve']['emoji']} CVE.org", url=SOURCES["cve"]["site"])
    if info.get("published"):
        try:
            e.timestamp = datetime.fromisoformat(info["published"].replace("Z", "+00:00"))
        except ValueError:
            pass
    e.set_footer(text="Cipher Cartel • CVE Program")
    return e


async def load_cve(cve_id: str) -> Optional[dict]:
    if cve_id in _cve_cache:
        return _cve_cache[cve_id]
    url = cve_record_url(cve_id)
    if not url:
        return None
    info = parse_cve(await get_json(url))
    if info:
        _cve_cache[cve_id] = info
        if len(_cve_cache) > 2000:
            for k in list(_cve_cache)[:500]:
                _cve_cache.pop(k, None)
    return info


# ----------------------------------------------------------------------------
# Posting
# ----------------------------------------------------------------------------
def _channel_for(cfg: dict):
    if not cfg.get("news_channel_id"):
        return None
    return _bot.get_channel(cfg["news_channel_id"])


def _ping(cfg: dict):
    role = cfg.get("news_role_id")
    return (f"<@&{role}>" if role else None), discord.AllowedMentions(roles=True)


def _remember(cfg: dict, key: str, ids: list, limit: int = SEEN_LIMIT):
    lst = cfg["news_seen"].setdefault(key, [])
    for i in ids:
        if i not in lst:
            lst.append(i)
    cfg["news_seen"][key] = lst[-limit:]


async def post_new_items(channel, cfg: dict, key: str, items: list):
    # First time we see this source for this server: silently record what's
    # already published so we don't flood the channel.
    if key not in cfg["news_seen"]:
        cfg["news_seen"][key] = [i["id"] for i in items][-SEEN_LIMIT:]
        return

    seen = set(cfg["news_seen"][key])
    new = [i for i in items if i["id"] not in seen]
    if not new:
        return
    to_post = list(reversed(new[:MAX_POSTS_PER_SOURCE]))  # oldest first
    content, allowed = _ping(cfg)

    for item in to_post:
        if item.get("needs_enrich"):
            await enrich_item(item)
        try:
            await channel.send(content=content, embed=news_embed(key, item), allowed_mentions=allowed)
        except discord.HTTPException:
            log.exception("could not post to news channel %s", channel.id)
            return
        await asyncio.sleep(1)
    _remember(cfg, key, [i["id"] for i in new])


@tasks.loop(minutes=NEWS_INTERVAL_MIN)
async def news_cycle():
    try:
        guilds = [(g, c) for g, c in _store.data["guilds"].items() if c.get("news_channel_id")]
        if not guilds:
            return
        needed = {k for _, c in guilds for k in enabled_sources(c) if k != "cve"}
        keys = sorted(needed)
        results = await asyncio.gather(*(fetch_source(k) for k in keys), return_exceptions=True)
        fetched = {}
        for k, r in zip(keys, results):
            if isinstance(r, Exception):
                log.warning("news fetch failed: %s", r)
            else:
                fetched[k] = r

        for gid, cfg in guilds:
            cfg.setdefault("news_seen", {})
            channel = _channel_for(cfg)
            if channel is None:
                continue
            for k in enabled_sources(cfg):
                if k in fetched:
                    await post_new_items(channel, cfg, k, fetched[k])
        _store.save()
    except Exception:
        log.exception("news_cycle crashed (will retry next interval)")


@tasks.loop(minutes=CVE_INTERVAL_MIN)
async def cve_cycle():
    try:
        guilds = [
            (g, c) for g, c in _store.data["guilds"].items()
            if c.get("news_channel_id") and "cve" in enabled_sources(c)
        ]
        if not guilds:
            return

        delta = await get_json(CVE_DELTA_URL)
        ids = [n["cveId"] for n in delta.get("new", [])]
        sem = asyncio.Semaphore(6)

        async def one(cid):
            async with sem:
                try:
                    return await load_cve(cid)
                except Exception:
                    log.debug("cve load failed %s", cid, exc_info=True)
                    return None

        infos = [i for i in await asyncio.gather(*(one(c) for c in ids)) if i]

        for gid, cfg in guilds:
            cfg.setdefault("news_seen", {})
            channel = _channel_for(cfg)
            if channel is None:
                continue
            threshold = cfg.get("cve_min_cvss")
            threshold = CVE_MIN_CVSS if threshold is None else float(threshold)
            seen = set(cfg["news_seen"].setdefault("cve", []))
            hits = [i for i in infos if i["score"] is not None and i["score"] >= threshold and i["id"] not in seen]
            hits.sort(key=lambda i: i["score"], reverse=True)
            content, allowed = _ping(cfg)
            for info in hits[:MAX_POSTS_PER_SOURCE]:
                try:
                    await channel.send(content=content, embed=cve_embed(info), allowed_mentions=allowed)
                except discord.HTTPException:
                    log.exception("could not post CVE to %s", channel.id)
                    break
                await asyncio.sleep(1)
            _remember(cfg, "cve", [i["id"] for i in hits], limit=1000)
        _store.save()
    except Exception:
        log.exception("cve_cycle crashed (will retry next interval)")


@news_cycle.before_loop
@cve_cycle.before_loop
async def _wait_ready():
    await _bot.wait_until_ready()


async def baseline_guild(cfg: dict):
    """Mark every currently-published article as seen so nothing old is posted."""
    cfg["news_seen"] = {}
    keys = [k for k in enabled_sources(cfg) if k != "cve"]
    results = await asyncio.gather(*(fetch_source(k) for k in keys), return_exceptions=True)
    for k, r in zip(keys, results):
        if not isinstance(r, Exception):
            cfg["news_seen"][k] = [i["id"] for i in r][-SEEN_LIMIT:]
    cfg["news_seen"].setdefault("cve", [])


# ----------------------------------------------------------------------------
# Slash commands
# ----------------------------------------------------------------------------
admin_only = app_commands.checks.has_permissions(manage_guild=True)


@app_commands.command(name="setnewschannel", description="Set the channel for cyber-security news posts")
@app_commands.describe(channel="Channel for news (default: this channel)")
@app_commands.guild_only()
@admin_only
async def setnewschannel(interaction: discord.Interaction, channel: Optional[discord.TextChannel] = None):
    await interaction.response.defer(ephemeral=True)
    channel = channel or interaction.channel
    perms = channel.permissions_for(interaction.guild.me)
    if not (perms.send_messages and perms.embed_links):
        return await interaction.followup.send(
            f"❌ I need **Send Messages** and **Embed Links** in {channel.mention}.", ephemeral=True
        )
    cfg = _store.guild(interaction.guild_id)
    cfg["news_channel_id"] = channel.id
    await baseline_guild(cfg)
    _store.save()
    await interaction.followup.send(
        f"✅ Security news will be posted in {channel.mention}.\n"
        f"Sources enabled: **{len(enabled_sources(cfg))}** (see `/newssources`). "
        "Only *new* articles from now on will be posted.",
        ephemeral=True,
    )


@app_commands.command(name="setnewsrole", description="Role to ping for news posts (leave empty to clear)")
@app_commands.guild_only()
@admin_only
async def setnewsrole(interaction: discord.Interaction, role: Optional[discord.Role] = None):
    cfg = _store.guild(interaction.guild_id)
    cfg["news_role_id"] = role.id if role else None
    _store.save()
    await interaction.response.send_message(
        f"✅ News will ping {role.mention}." if role else "✅ News role ping cleared.",
        ephemeral=True, allowed_mentions=discord.AllowedMentions.none(),
    )


@app_commands.command(name="stopnews", description="Turn off automatic news posting")
@app_commands.guild_only()
@admin_only
async def stopnews(interaction: discord.Interaction):
    _store.guild(interaction.guild_id)["news_channel_id"] = None
    _store.save()
    await interaction.response.send_message("🔕 Automatic news posting disabled.", ephemeral=True)


@app_commands.command(name="newssources", description="Show which news sources are enabled")
@app_commands.guild_only()
async def newssources(interaction: discord.Interaction):
    cfg = _store.guild(interaction.guild_id)
    on = set(enabled_sources(cfg))
    lines = [f"{'✅' if k in on else '⬜'} {v['emoji']} **{v['name']}** (`{k}`)" for k, v in SOURCES.items()]
    ch = f"<#{cfg['news_channel_id']}>" if cfg.get("news_channel_id") else "not set — use `/setnewschannel`"
    thr = cfg.get("cve_min_cvss")
    thr = CVE_MIN_CVSS if thr is None else thr
    e = discord.Embed(title="📡 News sources", description="\n".join(lines), color=discord.Color.blurple())
    e.add_field(name="News channel", value=ch, inline=False)
    e.add_field(name="CVE minimum CVSS", value=str(thr), inline=True)
    e.add_field(name="Check interval", value=f"{NEWS_INTERVAL_MIN} min (CVE: {CVE_INTERVAL_MIN} min)", inline=True)
    await interaction.response.send_message(embed=e, ephemeral=True)


@app_commands.command(name="togglesource", description="Turn a news source on or off")
@app_commands.describe(source="Which source to toggle")
@app_commands.choices(source=SOURCE_CHOICES)
@app_commands.guild_only()
@admin_only
async def togglesource(interaction: discord.Interaction, source: app_commands.Choice[str]):
    await interaction.response.defer(ephemeral=True)
    cfg = _store.guild(interaction.guild_id)
    current = enabled_sources(cfg)
    if source.value in current:
        current.remove(source.value)
        cfg["news_sources"] = current
        msg = f"⬜ **{source.name}** disabled."
    else:
        current.append(source.value)
        cfg["news_sources"] = current
        cfg["news_seen"].pop(source.value, None)  # re-baseline so old posts aren't dumped
        msg = f"✅ **{source.name}** enabled."
    _store.save()
    await interaction.followup.send(msg, ephemeral=True)


@app_commands.command(name="setcvescore", description="Minimum CVSS score for automatic CVE posts")
@app_commands.describe(min_score="0-10 (default 9.0 = critical only)")
@app_commands.guild_only()
@admin_only
async def setcvescore(interaction: discord.Interaction, min_score: app_commands.Range[float, 0.0, 10.0]):
    _store.guild(interaction.guild_id)["cve_min_cvss"] = float(min_score)
    _store.save()
    await interaction.response.send_message(f"✅ CVEs with CVSS ≥ **{min_score}** will be posted.", ephemeral=True)


@app_commands.command(name="news", description="Latest security headlines")
@app_commands.describe(source="One source (default: all)", limit="Headlines per source (1-8)")
@app_commands.choices(source=NEWS_CHOICES)
async def news_cmd(
    interaction: discord.Interaction,
    source: Optional[app_commands.Choice[str]] = None,
    limit: app_commands.Range[int, 1, 8] = 3,
):
    await interaction.response.defer()
    keys = [source.value] if source else [k for k in SOURCES if k != "cve"]
    results = await asyncio.gather(*(fetch_source(k) for k in keys), return_exceptions=True)

    e = discord.Embed(title="📰 Latest security news", color=discord.Color.blurple())
    for k, r in zip(keys, results):
        src = SOURCES[k]
        if isinstance(r, Exception):
            value = "⚠️ Could not fetch right now."
        else:
            value = "\n".join(f"• [{trunc(i['title'], 90)}]({i['link']})" for i in r[:limit])
        e.add_field(name=f"{src['emoji']} {src['name']}", value=trunc(value, 1024), inline=False)
    await interaction.followup.send(embed=e)


@app_commands.command(name="cve", description="Look up a CVE record")
@app_commands.describe(cve_id="e.g. CVE-2024-3094")
async def cve_cmd(interaction: discord.Interaction, cve_id: str):
    await interaction.response.defer()
    cve_id = cve_id.strip().upper()
    if not CVE_ID_RE.match(cve_id):
        return await interaction.followup.send("❌ Use the format `CVE-YYYY-NNNN`.")
    try:
        info = await load_cve(cve_id)
    except aiohttp.ClientResponseError as exc:
        msg = "CVE not found (or not published yet)." if exc.status == 404 else "CVE data source returned an error."
        return await interaction.followup.send(f"❌ {msg}")
    except Exception:
        log.exception("cve lookup failed")
        return await interaction.followup.send("❌ Could not fetch CVE data right now.")
    if not info:
        return await interaction.followup.send("❌ That CVE is rejected or not published.")
    await interaction.followup.send(embed=cve_embed(info))


COMMANDS = [
    setnewschannel, setnewsrole, stopnews, newssources,
    togglesource, setcvescore, news_cmd, cve_cmd,
]


# ----------------------------------------------------------------------------
# Wiring
# ----------------------------------------------------------------------------
async def setup(bot: discord.Client, store):
    """Call from the bot's setup_hook BEFORE tree.sync()."""
    global _bot, _store, _session
    _bot, _store = bot, store
    _session = aiohttp.ClientSession(headers=HEADERS, timeout=aiohttp.ClientTimeout(total=25))
    for cmd in COMMANDS:
        bot.tree.add_command(cmd)
    if not news_cycle.is_running():
        news_cycle.start()
    if not cve_cycle.is_running():
        cve_cycle.start()


async def close():
    if _session:
        await _session.close()
