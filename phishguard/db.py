import json, os, sqlite3
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "instance", "phishguard.db")


def _conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS analyses(
            id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL, kind TEXT NOT NULL,
            preview TEXT NOT NULL, score INTEGER NOT NULL, level TEXT NOT NULL, result TEXT NOT NULL)""")


def save(result: dict) -> int:
    with _conn() as c:
        cur = c.execute("INSERT INTO analyses(created,kind,preview,score,level,result) VALUES(?,?,?,?,?,?)",
                        (datetime.now(timezone.utc).isoformat(timespec="seconds"), result["type"],
                         str(result["input"])[:120], result["score"], result["level"], json.dumps(result)))
        return cur.lastrowid


def history(limit=50):
    with _conn() as c:
        rows = c.execute("SELECT id,created,kind,preview,score,level FROM analyses ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]


def get(analysis_id: int):
    with _conn() as c:
        r = c.execute("SELECT created,result FROM analyses WHERE id=?", (analysis_id,)).fetchone()
    if not r:
        return None
    d = json.loads(r["result"]); d["id"] = analysis_id; d["created"] = r["created"]
    return d


def clear():
    with _conn() as c:
        c.execute("DELETE FROM analyses")
