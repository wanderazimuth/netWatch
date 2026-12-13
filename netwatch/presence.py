"""Who's home: a person is home while one of their phones (or watches) is on the network.

Laptops and TVs stay home when people leave, so only these kinds count. Phones also go quiet
on Wi-Fi while they sleep (gaps of 20-60 minutes are common here), so someone only counts as
away once all their phones have been gone for away_after; shorter gaps are bridged.
"""

from __future__ import annotations

import json
import sqlite3
import time

from . import db
from .tracker import Event

KINDS = ("phone", "wearable")
WAKE_WITHIN = 24 * 3600  # nudge phones seen this recently; one gone longer is away, not asleep
STATE_KEY = "presence_state"  # who was home at the last scan; beside the settings, not one of them


def phones(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(f"SELECT * FROM devices WHERE person IS NOT NULL AND kind IN ({', '.join('?' * len(KINDS))})",
                        KINDS).fetchall()


def wake_targets(conn: sqlite3.Connection, seen: set[str], now: int) -> dict[str, str]:
    """People's phones the sweep missed but that were here lately: mac -> last known IP."""
    return {r["mac"]: r["ip"] for r in phones(conn)
            if r["mac"] not in seen and r["ip"] and now - r["last_seen"] < WAKE_WITHIN}


def home_now(conn: sqlite3.Connection, now: int, away_after: int) -> dict[str, tuple[bool, int]]:
    """Each person with a phone: (home, when a phone of theirs was last seen)."""
    out: dict[str, tuple[bool, int]] = {}
    for r in phones(conn):
        last = max(out.get(r["person"], (False, 0))[1], r["last_seen"])
        out[r["person"]] = (now - last < away_after, last)
    return out


def changes(conn: sqlite3.Connection, now: int, away_after: int) -> list[Event]:
    """Arrivals and departures since the last scan, judged as the dashboard judges them: someone
    leaves once all their phones have been gone for away_after, so a sleeping phone isn't a departure."""
    current = home_now(conn, now, away_after)
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (STATE_KEY,)).fetchone()
    before = json.loads(row["value"]) if row else None
    events = []
    for person, (home, last) in sorted(current.items()):
        if before is None or person not in before or before[person] == home:
            continue
        if home:
            events.append(Event("arrived", "", None, person))
        else:
            t = time.localtime(last)
            events.append(Event("left", "", None, person, seconds=now - last,
                                detail=f"{t.tm_hour % 12 or 12}:{t.tm_min:02d} {'am' if t.tm_hour < 12 else 'pm'}"))
    state = {person: home for person, (home, _) in current.items()}
    if state != before:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)"
                     " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (STATE_KEY, json.dumps(state)))
        conn.commit()
    return events


def bridge(spans: list[list[int]], gap: int) -> list[list[int]]:
    """The union of [from, to] spans, joining ones less than gap seconds apart."""
    out: list[list[int]] = []
    for a, b in sorted(spans):
        if out and a - out[-1][1] < gap:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def people(conn: sqlite3.Connection, names: list[str], start: int, end: int, offline_after: int,
           away_after: int, spans_of) -> list[dict]:
    """Each person on the list (and anyone else a phone belongs to): home or away, since when,
    and when they were home between start and end. spans_of(conn, mac, start, end, offline_after)
    gives a device's online spans."""
    rows = phones(conn)
    out = []
    for name in names + sorted({r["person"] for r in rows} - set(names)):
        mine = [r for r in rows if r["person"] == name]
        spans = bridge([s for r in mine for s in spans_of(conn, r["mac"], start, end, offline_after)["spans"]],
                       away_after)
        last_seen = max((r["last_seen"] for r in mine), default=None)
        # Still home while the last sighting is within the grace period.
        home = bool(mine) and last_seen is not None and end - last_seen < away_after
        if home and spans:
            spans[-1][1] = end
        out.append({
            "person": name,
            "devices": [{"mac": r["mac"], "name": db.display_name(r)} for r in mine],
            "home": home if mine else None,
            # Home since they arrived; away since their phone was last seen.
            "since": (spans[-1][0] if spans else None) if home else last_seen,
            "spans": spans,
        })
    return out
