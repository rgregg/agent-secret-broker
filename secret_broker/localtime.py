"""Times on the approval site, in the viewer's own time zone.

The server renders every time as `<time datetime='2026-12-17T22:05:09Z' data-lt=FMT>2026-12-17 22:05 UTC</time>`:
a machine-readable UTC instant plus a text that says UTC, which is what a browser without JavaScript shows.
`JS` (on every page, under the page's script nonce) rewrites each one with Intl.DateTimeFormat in the browser's
own time zone, e.g. "Dec 17, 2:05 PM", and puts the full local time, with its zone, in the title.

FMT is one of:
  dt    date and time ("Dec 17, 2:05 PM"; the year too when it is not this year)
  dts   the same with seconds (request details, where steps are seconds apart)
  d     date only ("Dec 17, 2026")
  t     time only ("2:05 PM")
  ts    time with seconds ("2:05:09 PM"; a request's timeline)
  auto  time only when it is today, else date and time (the history list)
  title the text stays (it is relative, like "3m ago"); only the title becomes the local time

Text made with no browser to format it (push notification bodies) uses the configured display time zone
(`display_timezone`, default America/Los_Angeles) through `text()`. The audit log and the APIs stay UTC ISO.
"""
import calendar
import html
import time

DEFAULT_TZ = "America/Los_Angeles"
FORMATS = ("dt", "dts", "d", "t", "ts", "auto", "title")


def parse_config(raw, field="display_timezone"):
    """The display time zone for server-made text (a zoneinfo.ZoneInfo). None means the default; a name the
    system does not know is a config error naming the field. A missing time zone database only falls back to
    UTC for the default (a deploy must not fail over it); `zone_name()` then says UTC."""
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    if raw is None:
        try:
            return ZoneInfo(DEFAULT_TZ)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            return ZoneInfo("UTC") if _has_utc() else None
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field} must be an IANA time zone name like {DEFAULT_TZ}")
    try:
        return ZoneInfo(raw.strip())
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError(f"{field}: unknown time zone {raw!r} (an IANA name like {DEFAULT_TZ})") from None


def _has_utc():
    from zoneinfo import ZoneInfo
    try:
        ZoneInfo("UTC")
        return True
    except Exception:       # noqa: BLE001 - no zone database at all: text() uses plain UTC
        return False


def epoch(t):
    """Epoch seconds from a number or a UTC text ('2026-12-17T22:05:09Z', '2026-12-17 22:05:09 UTC'); None if
    it is neither."""
    if isinstance(t, bool):
        return None
    if isinstance(t, (int, float)):
        return float(t) if t > 0 else None
    if not isinstance(t, str):
        return None
    s = t.strip().replace(" UTC", "Z").replace(" ", "T")
    if s.endswith("Z"):
        s = s[:-1]
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            return float(calendar.timegm(time.strptime(s.split(".")[0], fmt)))
        except ValueError:
            continue
    return None


def _utc_text(t, fmt, now):
    g = time.gmtime(t)
    if fmt == "dts":
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", g)
    if fmt == "d":
        return time.strftime("%Y-%m-%d UTC", g)
    if fmt == "t":
        return time.strftime("%H:%M UTC", g)
    if fmt == "ts":
        return time.strftime("%H:%M:%S UTC", g)
    if fmt == "auto":
        today = time.strftime("%Y-%m-%d", time.gmtime(now))
        return time.strftime("%H:%M UTC" if time.strftime("%Y-%m-%d", g) == today else "%m-%d %H:%M UTC", g)
    return time.strftime("%Y-%m-%d %H:%M UTC", g)


def tag(t, fmt="dt", text=None, now=None):
    """`<time>` markup for `t` (epoch seconds or a UTC text); "" when there is no time. A text that is not a time
    is returned escaped, as it is. `text` replaces the no-JavaScript text (fmt "title": a relative time)."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown time format {fmt!r}")
    if t is None or t == "" or t == 0:
        return ""
    s = epoch(t)
    if s is None:
        return html.escape(str(t)) if isinstance(t, str) else ""
    try:
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(s))
        shown = text if text is not None else _utc_text(s, fmt, time.time() if now is None else now)
    except (OverflowError, ValueError, OSError):
        return ""
    title = html.escape(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(s)), quote=True)
    return f"<time datetime='{iso}' data-lt={fmt} title='{title}'>{html.escape(shown)}</time>"


def text(t, tz, seconds=False):
    """'2:05 PM PST' in the display time zone `tz` (from parse_config), for text no browser formats."""
    from datetime import datetime, timezone
    s = epoch(t)
    if s is None:
        return ""
    d = datetime.fromtimestamp(s, tz or timezone.utc)
    hm = d.strftime("%I:%M:%S" if seconds else "%I:%M").lstrip("0")
    return f"{hm} {d.strftime('%p')} {d.strftime('%Z') or 'UTC'}"


# The formatter: every time[data-lt] in the page, then whatever a poll or a dialog adds later. `asbLT(root)`
# also formats a parsed fragment before a poll compares it with what is shown (so a reformatted list does
# not count as a change). Runs before the page's other scripts.
JS = r'''
(function(){
  if(!window.Intl||!Intl.DateTimeFormat)return;
  var F={},Y=new Date().getFullYear();
  function f(k,o){return F[k]||(F[k]=new Intl.DateTimeFormat(undefined,o));}
  var HM={hour:'numeric',minute:'2-digit'},MD={month:'short',day:'numeric'};
  function fmt(d,k){
    var y=d.getFullYear()!==Y,now=new Date();
    if(k==='t')return f('t',HM).format(d);
    if(k==='ts')return f('ts',{hour:'numeric',minute:'2-digit',second:'2-digit'}).format(d);
    if(k==='d')return f('d',{year:'numeric',month:'short',day:'numeric'}).format(d);
    if(k==='auto'&&d.toDateString()===now.toDateString())return f('t',HM).format(d);
    var o={month:'short',day:'numeric',hour:'numeric',minute:'2-digit'};
    if(k==='dts')o.second='2-digit';
    if(y)o.year='numeric';
    return f(k+(y?'y':''),o).format(d);}
  function one(el){
    var k=el.getAttribute('data-lt'),d=new Date(el.getAttribute('datetime')||'');
    if(isNaN(d.getTime()))return;
    el.title=f('full',{weekday:'short',year:'numeric',month:'short',day:'numeric',hour:'numeric',
      minute:'2-digit',second:'2-digit',timeZoneName:'short'}).format(d);
    if(k!=='title')el.textContent=fmt(d,k);
    el.removeAttribute('data-lt');el.setAttribute('data-ltz','');}
  window.asbLT=function(root){
    var els=(root||document).querySelectorAll('time[data-lt]');
    for(var i=0;i<els.length;i++){try{one(els[i]);}catch(x){}}};
  window.asbLT(document);
  if(window.MutationObserver&&document.body)
    new MutationObserver(function(){window.asbLT(document);})
      .observe(document.body,{childList:true,subtree:true});
})();
'''
