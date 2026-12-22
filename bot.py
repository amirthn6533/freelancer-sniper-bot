"""
Freelancer.com Official API -> Telegram Real-Time Project Sniper (100% Compliant)
- Read-only polling via Freelancer's official public REST API (NO auto-bidding, NO scraping).
- Persistent SQLite deduplication by project_id AND normalized title (blocks `-- 2` reposts).
- Smart scam/junk filtering, Keyword Trap detection, competitive bid calculator,
  and one-tap copyable proposal draft following Amir's short human formula.
"""

from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "seen_projects.db"
ENV_PATH = BASE_DIR / ".env"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("freelancer_sniper")


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_dotenv(ENV_PATH)

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
FREELANCER_OAUTH_TOKEN = os.getenv("FREELANCER_OAUTH_TOKEN", "").strip()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
MIN_AI_SCORE = int(os.getenv("MIN_AI_SCORE", "7"))

POLL_INTERVAL_SECONDS = int(os.getenv("POLL_INTERVAL_SECONDS", "90"))
MAX_BIDS = int(os.getenv("MAX_BIDS", "25"))
MAX_BIDS_WITH_TRAP = int(os.getenv("MAX_BIDS_WITH_TRAP", "50"))
MAX_AGE_MINUTES = int(os.getenv("MAX_AGE_MINUTES", "45"))
REQUIRE_PAYMENT_OR_DEPOSIT = os.getenv("REQUIRE_PAYMENT_OR_DEPOSIT", "false").lower() == "true"

# Official Freelancer Job IDs matching Amir's core stack:
# 13=Python, 95=Web Scraping, 1977=Automation, 2164=API Development,
# 1093=Frontend/Playwright/QA adjacent, 2906=AI/Classification, 2924=AI App Dev,
# 63=Data/ML, 1088=API, 2376=Telegram API, 2327=Chatbot, 2839=AI Development
DEFAULT_JOB_IDS = [
    13, 95, 1977, 2164, 1088, 2376, 2327, 2839,
]
JOB_IDS = [
    int(x.strip())
    for x in os.getenv("JOB_IDS", ",".join(map(str, DEFAULT_JOB_IDS))).split(",")
    if x.strip().isdigit()
]

# Strong positive signals in title/description
POSITIVE_KEYWORDS = {
    "python", "scraper", "scraping", "playwright", "selenium", "beautifulsoup",
    "automation", "automate", "telegram", "whatsapp", "discord", "chatbot",
    "rag", "llm", "openai", "claude", "gemini", "langchain", "fastapi", "flask",
    "api", "webhook", "pdf", "ocr", "excel", "google sheets", "pytest", "qa",
    "sqlite", "postgresql", "linux", "docker", "pandas", "scikit-learn",
}

# Hard blocklist: scams, ToS violations, unpaid-work traps, and totally off-stack jobs
BLOCKLIST_PATTERNS = [
    r"\bflash\s+usdt\b",
    r"\bchicken\s+road\b",
    r"\bcasino\b|\bbetting\s+bot\b|\bgambling\b",
    r"\bturnitin\b",
    r"\binstall\s+and\s+run\s+successful\b",
    r"\bcommission[- ]only\b|\bcold\s+call",
    r"\bastrology\b|\bvedic\b|\bnumerology\b|\bpanchang\b",
    r"\bpcb\s+layout\b|\bpt-100\b|\bautocad\b|\bvissim\b|\bcrestron\b",
    r"\b3d\s+animation\b|\bblender\b|\broblox\b",
    r"\bsms\s+verification\b|\bscan\s+a?\s*qr\s*code\b",
    r"\bwordpress\b|\bwoocommerce\b|\bshopify\s+theme\b",
    r"\blogo\s+design\b|\bcanva\b|\bvideo\s+editor\b|\bvoice\s+recording\b",
    r"\busername\s+sniper\b|\bvanity\s+sniper\b|\bbypass\s+captcha\b",
    r"\bschool\s+erp\b.*\b(android|iphone|ios)\b",
    r"\bdissertation\b|\bthesis\b|\bexam\s+help\b|\bmaths?\s+assessment\b",
    r"\bcpanel\b|\bwhmcs\b|\bcalculix\b|\bstructural\s+analysis\b|\bmechanical\s+engineering\b",
]
BLOCKLIST_RE = [re.compile(p, re.I) for p in BLOCKLIST_PATTERNS]

KEYWORD_TRAP_PATTERNS = [
    re.compile(r"(?:start|begin)\s+(?:your\s+)?(?:proposal|bid|message|reply)\s+with\s+['\"`]?([A-Za-z0-9 _\-!]{2,35})['\"`]?", re.I),
    re.compile(r"(?:include|write|mention|put)\s+(?:the\s+)?(?:word|phrase|code)\s+['\"`]?([A-Za-z0-9 _\-!]{2,35})['\"`]?", re.I),
]

# ---------------------------------------------------------------------------
# SQLite Persistent Deduplication
# ---------------------------------------------------------------------------


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS seen_projects (
            project_id INTEGER PRIMARY KEY,
            title_hash TEXT NOT NULL,
            title TEXT NOT NULL,
            seen_at INTEGER NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_title_hash ON seen_projects(title_hash)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS bot_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            project_id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            category TEXT,
            ai_score INTEGER,
            bid_count INTEGER,
            sent_at INTEGER NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def get_setting(conn: sqlite3.Connection, key: str, default: str) -> str:
    cur = conn.execute("SELECT value FROM bot_settings WHERE key = ?", (key,))
    row = cur.fetchone()
    return row[0] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO bot_settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )
    conn.commit()


def normalize_title_hash(title: str) -> str:
    # Collapse repost suffixes like " -- 2", " - 22/12/2026 ..." and punctuation
    t = title.lower().strip()
    t = re.sub(r"\s*--\s*\d+\s*$", "", t)
    t = re.sub(r"\s*-\s*\d{2}/\d{2}/\d{4}.*$", "", t)
    t = re.sub(r"[^a-z0-9]+", " ", t).strip()
    return hashlib.sha1(t.encode("utf-8")).hexdigest()


def is_seen(conn: sqlite3.Connection, project_id: int, title: str) -> bool:
    th = normalize_title_hash(title)
    cur = conn.execute(
        "SELECT 1 FROM seen_projects WHERE project_id = ? OR title_hash = ? LIMIT 1",
        (project_id, th),
    )
    return cur.fetchone() is not None


def mark_seen(conn: sqlite3.Connection, project_id: int, title: str) -> None:
    th = normalize_title_hash(title)
    conn.execute(
        "INSERT OR IGNORE INTO seen_projects (project_id, title_hash, title, seen_at) VALUES (?, ?, ?, ?)",
        (project_id, th, title, int(time.time())),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# Freelancer Official Public REST API Client (Read-Only)
# ---------------------------------------------------------------------------


def fetch_active_projects(limit: int = 30) -> list[dict[str, Any]]:
    params: list[tuple[str, str]] = [
        ("limit", str(limit)),
        ("full_description", "true"),
        ("job_details", "true"),
        ("languages[]", "en"),
        ("sort_field", "time_submitted"),
    ]
    for jid in JOB_IDS:
        params.append(("jobs[]", str(jid)))

    query = urllib.parse.urlencode(params)
    url = f"https://www.freelancer.com/api/projects/0.1/projects/active/?{query}"
    headers = {"User-Agent": "AmirFreelancerAlertBot/1.0 (+read-only)"}
    if FREELANCER_OAUTH_TOKEN:
        headers["freelancer-oauth-v1"] = FREELANCER_OAUTH_TOKEN
        url += "&user_details=true&user_status=true&user_employer_reputation=true&user_country_details=true"

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        payload = json.loads(resp.read().decode("utf-8"))

    if payload.get("status") != "success":
        raise RuntimeError(f"Freelancer API returned non-success: {payload}")
    res = payload.get("result", {})
    projects = res.get("projects", [])
    users = res.get("users") or {}
    # Attach owner metadata directly onto each project dict when authenticated
    if users:
        for p in projects:
            oid = str(p.get("owner_id") or "")
            if oid and oid in users:
                p["_owner"] = users[oid]
    return projects


_SELF_USER_ID: int | None = None


def get_self_user_id() -> int | None:
    global _SELF_USER_ID
    if _SELF_USER_ID is not None or not FREELANCER_OAUTH_TOKEN:
        return _SELF_USER_ID
    try:
        req = urllib.request.Request(
            "https://www.freelancer.com/api/users/0.1/self/",
            headers={"freelancer-oauth-v1": FREELANCER_OAUTH_TOKEN, "User-Agent": "AmirFreelancerAlertBot/1.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        uid = (data.get("result") or {}).get("id")
        if uid:
            _SELF_USER_ID = int(uid)
    except Exception as e:
        log.warning("Could not fetch self user id: %s", e)
    return _SELF_USER_ID


def fetch_my_recent_bids(limit: int = 10) -> list[dict[str, Any]]:
    uid = get_self_user_id()
    if not uid or not FREELANCER_OAUTH_TOKEN:
        return []
    try:
        url = (
            f"https://www.freelancer.com/api/projects/0.1/bids/"
            f"?bidders[]={uid}&limit={limit}&project_details=true"
        )
        req = urllib.request.Request(
            url,
            headers={"freelancer-oauth-v1": FREELANCER_OAUTH_TOKEN, "User-Agent": "AmirFreelancerAlertBot/1.0"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        res = data.get("result") or {}
        bids = res.get("bids") or []
        projs = res.get("projects") or {}
        for b in bids:
            pid_str = str(b.get("project_id") or "")
            if pid_str in projs:
                b["_project"] = projs[pid_str]
        return bids
    except Exception as e:
        log.warning("Could not fetch recent bids: %s", e)
        return []


# ---------------------------------------------------------------------------
# Filtering, Keyword Trap Detection & Tailored Proposal Drafts
# ---------------------------------------------------------------------------


@dataclass
class EvaluatedProject:
    project_id: int
    title: str
    url: str
    age_minutes: float
    bid_count: int
    bid_avg: float
    budget_min: float
    budget_max: float
    currency_code: str
    currency_sign: str
    is_hourly: bool
    keyword_trap: str | None
    category: str
    suggested_bid: float
    m1_amount: float
    m2_amount: float
    draft: str
    score: int
    owner_summary: str | None = None
    payment_verified: bool | None = None
    deposit_made: bool | None = None
    upgrade_badges: str | None = None
    ai_win_score: int | None = None
    ai_verdict: str | None = None


def detect_keyword_trap(text: str) -> str | None:
    for rx in KEYWORD_TRAP_PATTERNS:
        m = rx.search(text)
        if m:
            phrase = m.group(1).strip(" .,:;\"'")
            if 2 <= len(phrase) <= 35:
                return phrase
    return None


def classify_category(text_lower: str) -> str:
    if any(k in text_lower for k in ("telegram", "whatsapp", "discord", "aiogram", "telethon")):
        return "bot"
    if any(k in text_lower for k in ("pdf", "ocr", "invoice", "scanned")):
        return "pdf_ocr"
    if any(k in text_lower for k in ("rag", "chatbot", "llm", "openai", "claude", "gemini", "langchain", "ai agent")):
        return "ai_rag"
    if any(k in text_lower for k in ("playwright", "selenium", "pytest", "qa", "test case", "end-to-end")):
        return "qa"
    if any(k in text_lower for k in ("scrap", "crawl", "lead", "directory", "price track")):
        return "scraping"
    return "python_api"


def compute_competitive_bid(bmin: float, bmax: float, bavg: float) -> tuple[float, float, float]:
    # Target ~28-30% below average bid, clamped safely inside [bmin, bmax]
    if bavg and bavg > 0:
        target = bavg * 0.72
    elif bmin and bmax:
        target = bmin + (bmax - bmin) * 0.30
    else:
        target = bmin or 30.0

    if bmin > 0:
        target = max(target, bmin)
    if bmax > 0:
        target = min(target, bmax)

    # Clean rounding
    if target >= 1000:
        bid = round(target / 50) * 50
    elif target >= 100:
        bid = round(target / 5) * 5
    else:
        bid = round(target)
    bid = max(bid, 1)
    m1 = round(bid * 0.45)
    m2 = bid - m1
    return float(bid), float(m1), float(m2)


def generate_ai_eval_and_draft(
    title: str, desc: str, budget_text: str, bid_count: int, keyword_trap: str | None
) -> tuple[int | None, str | None, str | None]:
    """Calls Gemini REST API once to (1) judge win-probability 1-10 and (2) write Amir's 65-90w proposal."""
    if not GEMINI_API_KEY:
        return None, None, None
    trap_rule = (
        f'- Start the VERY FIRST LINE of proposal with the exact keyword trap: "{keyword_trap}" followed by a blank line.\n'
        if keyword_trap
        else ""
    )
    prompt = (
        "You are an expert freelance bid advisor for Amir (Python, Automation, Web Scraping, AI/RAG, Telegram/WhatsApp Bots, FastAPI/Flask APIs, Playwright/Pytest QA).\n"
        "Analyze this Freelancer.com project and return STRICT JSON ONLY (no markdown fences) with keys:\n"
        '{"win_score": <int 1-10>, "verdict": "<max 12 words explaining fit/risk>", "proposal": "<65-90 word proposal>"}\n\n'
        "SCORING RULES for win_score:\n"
        "- 8-10: Clear Python/AI/Scraping/Bot/API/QA scope, sane budget, realistic deliverable, non-scam.\n"
        "- 7: Solid match in Amir's stack with fair budget and no free-work trap.\n"
        "- 1-6: Scam/homework/free-work trap/impossible budget (e.g. $20 full SaaS)/vague/off-stack (WordPress/iOS/hardware/graphic design).\n\n"
        "PROPOSAL STRICT RULES:\n"
        f"{trap_rule}"
        "- Total length: 65 to 90 words MAX. Short, natural, human tone.\n"
        "- Line 1-2: Directly address the single most specific technical detail in the client's brief (NO generic 'Dear Sir' or 'I have 5 years experience').\n"
        "- Mention a quick free mini-sample/test upfront in chat AND that you're happy to offer a good discount once we review the details.\n"
        "- DO NOT mention any dollar/rupee/euro price number inside the proposal text.\n"
        "- DO NOT beg for a 5-star review or say 'I am new on Freelancer'.\n"
        "- End directly with 2 short, practical questions NOT already answered in the brief.\n\n"
        f"BUDGET: {budget_text} | CURRENT BIDS: {bid_count}\n"
        f"PROJECT TITLE: {title}\n"
        f"PROJECT DESCRIPTION:\n{desc[:2500]}"
    )
    url = "https://generativelanguage.googleapis.com/v1beta/interactions"
    models_to_try = [GEMINI_MODEL] + [m for m in ("gemini-2.5-flash", "gemini-2.5-flash-lite") if m != GEMINI_MODEL]
    for model_name in models_to_try:
        body = json.dumps({"model": model_name, "input": prompt}).encode("utf-8")
        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": GEMINI_API_KEY,
                },
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = ""
            for step in data.get("steps") or []:
                if isinstance(step, dict) and step.get("type") == "model_output":
                    for item in step.get("content") or []:
                        if isinstance(item, dict) and item.get("text"):
                            text += str(item["text"])
            if not text:
                for out in data.get("outputs") or []:
                    if isinstance(out, dict):
                        if out.get("text"):
                            text += str(out["text"])
                        for part in out.get("parts") or []:
                            if isinstance(part, dict) and part.get("text"):
                                text += str(part["text"])
            if not text:
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
            raw = text.strip()
            raw = re.sub(r"^```(?:json)?\s*", "", raw, flags=re.I)
            raw = re.sub(r"\s*```$", "", raw)
            parsed = json.loads(raw)
            win_score = int(parsed.get("win_score", 7))
            verdict = str(parsed.get("verdict") or "").strip()[:120]
            proposal = str(parsed.get("proposal") or "").strip()
            if proposal and len(proposal.split()) >= 25:
                log.info("Gemini (%s) judged %d/10 — %s", model_name, win_score, verdict)
                return win_score, verdict, proposal
        except Exception as e:
            log.warning("Gemini model %s unavailable/parse error (%s); trying next...", model_name, e)
    return None, None, None


def build_draft(
    category: str, title: str, desc: str, budget_text: str, bid_count: int, keyword_trap: str | None
) -> tuple[int | None, str | None, str]:
    """Uses Gemini AI for win-score + project-specific draft when GEMINI_API_KEY is set,
    falling back cleanly to Amir's approved short human templates."""
    ai_score, ai_verdict, ai_text = generate_ai_eval_and_draft(title, desc, budget_text, bid_count, keyword_trap)
    if ai_text:
        return ai_score, ai_verdict, ai_text
    prefix = f"{keyword_trap}\n\n" if keyword_trap else ""

    templates = {
        "scraping": (
            "Hi! I can build this Python scraper/collector cleanly with steady rate pacing, deduplication, and structured Excel/CSV export plus clear setup docs.\n\n"
            "Share 1 target URL or keyword in chat and I'll send a free sample export (10–20 rows) first so you can verify accuracy—and I'm happy to offer a good discount once we confirm your exact fields.\n\n"
            "Quick questions:\n"
            "1) Which exact fields do you need in the output file?\n"
            "2) Is this a one-time extraction or a scheduled recurring run?"
        ),
        "bot": (
            "Hi! I can build this Python bot cleanly (aiogram/API + reliable state handling, database logging, and clean VPS/server setup) so every flow runs smoothly 24/7.\n\n"
            "If you share your main user flow in chat, I can spin up a quick free test demo of the core command first—and I'm happy to offer a good discount once we review the full workflow.\n\n"
            "Quick questions:\n"
            "1) Where should bot data/logs be stored (Google Sheets, SQLite, PostgreSQL, or a CRM)?\n"
            "2) Do you already have a VPS/server or need deployment included?"
        ),
        "pdf_ocr": (
            "Hi! I can build this Python PDF/OCR extraction pipeline handling both native and scanned files, exporting clean structured Excel/CSV with automatic checks for uncertain cells.\n\n"
            "Send 1 sample PDF in chat and I'll return a free test Excel output upfront so you can check the accuracy first—and I'm happy to offer a good discount once we review your files.\n\n"
            "Quick questions:\n"
            "1) Roughly how many PDFs per batch, and do they share similar layouts or vary?\n"
            "2) Do you prefer a simple local desktop tool or a small web app?"
        ),
        "ai_rag": (
            "Hi! I can build this custom Python AI/RAG assistant with clean document chunking, grounded answers with source citations, and reliable API/UI integration.\n\n"
            "If you share 1 sample document or prompt in chat, I'll run a quick free test output upfront so you can verify response quality first—and I'm happy to offer a good discount once we confirm scope.\n\n"
            "Quick questions:\n"
            "1) Which LLM API do you prefer (OpenAI, Claude, Gemini, or a local model)?\n"
            "2) Where should users access it (web widget, internal dashboard, or Telegram/API)?"
        ),
        "qa": (
            "Hi! I can build this automated Playwright/Pytest QA suite with clean Page Object Model structure, deterministic selectors, HTML reports, and CI/CD integration.\n\n"
            "If you share 1 core user flow or staging URL in chat, I'll write a quick free sample test case first so you can review the code quality—and I'm happy to offer a good discount once we map the full suite.\n\n"
            "Quick questions:\n"
            "1) Which browsers/endpoints are highest priority to cover first?\n"
            "2) Are you running CI on GitHub Actions, GitLab CI, or locally?"
        ),
        "python_api": (
            "Hi! I can build and deliver this Python/API automation cleanly with clear error handling, logging, and straightforward setup documentation.\n\n"
            "If you share a small sample input or endpoint details in chat, I'll put together a quick free proof-of-concept first so you can check the results—and I'm happy to offer a good discount once we confirm the full scope.\n\n"
            "Quick questions:\n"
            "1) What environment will this run on (Windows PC, Linux VPS, or cloud)?\n"
            "2) Do you have any existing scripts or sample files I should integrate with?"
        ),
    }
    return None, None, prefix + templates.get(category, templates["python_api"])


def evaluate_project(p: dict[str, Any], now_ts: float) -> tuple[EvaluatedProject | None, str]:
    pid = int(p.get("id", 0))
    title = (p.get("title") or "").strip()
    desc = (p.get("description") or p.get("preview_description") or "").strip()
    combined = f"{title}\n{desc}"
    combined_lower = combined.lower()

    # 1. Age check
    submitted = float(p.get("time_submitted") or now_ts)
    age_min = max(0.0, (now_ts - submitted) / 60.0)
    if age_min > MAX_AGE_MINUTES:
        return None, f"too old ({age_min:.0f}m > {MAX_AGE_MINUTES}m)"

    # 2. Scam & off-stack blocklist
    for rx in BLOCKLIST_RE:
        if rx.search(combined):
            return None, f"blocked ({rx.pattern})"

    # 3. Positive stack relevance check
    skill_names = {j.get("name", "").lower() for j in (p.get("jobs") or [])}
    hits = [kw for kw in POSITIVE_KEYWORDS if kw in combined_lower or kw in skill_names]
    if not hits:
        return None, "no core stack match"

    # 4. Keyword trap + bid count check
    trap = detect_keyword_trap(desc)
    bid_stats = p.get("bid_stats") or {}
    bid_count = int(bid_stats.get("bid_count") or 0)
    bid_avg = float(bid_stats.get("bid_avg") or 0.0)
    bid_limit = MAX_BIDS_WITH_TRAP if trap else MAX_BIDS
    if bid_count > bid_limit:
        return None, f"too many bids ({bid_count} > {bid_limit})"

    # 4b. Authenticated client verification filter (when FREELANCER_OAUTH_TOKEN is set)
    owner = p.get("_owner") or {}
    owner_status = owner.get("status") or {}
    pay_ver: bool | None = owner_status.get("payment_verified") if owner else None
    dep_made: bool | None = owner_status.get("deposit_made") if owner else None
    owner_summary: str | None = None
    if owner:
        if REQUIRE_PAYMENT_OR_DEPOSIT and not (pay_ver or dep_made):
            return None, "client not Payment Verified / Deposit Made"
        country = ((owner.get("location") or {}).get("country") or {}).get("name") or "Unknown"
        emp_hist = (owner.get("employer_reputation") or {}).get("entire_history") or {}
        rating = float(emp_hist.get("overall") or 0.0)
        reviews = int(emp_hist.get("reviews") or 0)
        badges = []
        if pay_ver:
            badges.append("💳 Payment ✅")
        if dep_made:
            badges.append("🏦 Deposit ✅")
        if owner_status.get("identity_verified"):
            badges.append("🪪 ID ✅")
        badge_str = " · ".join(badges) if badges else "⚠️ Unverified"
        owner_summary = f"{rating:.1f}★ ({reviews}) · {country} | {badge_str}"

    # 5. Budget & currency
    budget = p.get("budget") or {}
    bmin = float(budget.get("minimum") or 0.0)
    bmax = float(budget.get("maximum") or 0.0)
    cur = p.get("currency") or {}
    cur_code = cur.get("code") or "USD"
    cur_sign = cur.get("sign") or "$"
    is_hourly = p.get("type") == "hourly"

    # 5b. Paid client upgrade badges (guaranteed serious/verified buyers)
    up = p.get("upgrades") or {}
    up_badges: list[str] = []
    if up.get("urgent") or p.get("urgent"):
        up_badges.append("🔥 URGENT")
    if up.get("featured") or p.get("featured"):
        up_badges.append("⭐ FEATURED")
    if up.get("NDA"):
        up_badges.append("🔒 NDA")
    if up.get("recruiter"):
        up_badges.append("👔 RECRUITER")
    if up.get("assisted") or p.get("assisted"):
        up_badges.append("🛡 ASSISTED")
    prepaid = p.get("active_prepaid_milestone") or up.get("active_prepaid_milestone") or {}
    if isinstance(prepaid, dict) and prepaid.get("amount"):
        up_badges.append("💰 PREPAID")
    upgrade_badges = " · ".join(up_badges) if up_badges else None

    seo_url = (p.get("seo_url") or "").lstrip("/")
    url = f"https://www.freelancer.com/projects/{seo_url}/details" if seo_url else f"https://www.freelancer.com/projects/{pid}/details"

    category = classify_category(combined_lower)
    sug_bid, m1, m2 = compute_competitive_bid(bmin, bmax, bid_avg)
    budget_text = f"{cur_sign}{bmin:,.0f}-{cur_sign}{bmax:,.0f} {cur_code}" + ("/hr" if is_hourly else "")
    ai_win_score, ai_verdict, draft = build_draft(category, title, desc, budget_text, bid_count, trap)

    if ai_win_score is not None and ai_win_score < MIN_AI_SCORE:
        return None, f"AI judge rejected ({ai_win_score}/10 < {MIN_AI_SCORE}: {ai_verdict})"

    # Quality score (0-100) for prioritizing alerts
    score = 50
    if bid_count <= 10:
        score += 25
    elif bid_count <= 20:
        score += 15
    if age_min <= 10:
        score += 15
    if trap:
        score += 15
    if len(hits) >= 3:
        score += 10
    if pay_ver or dep_made or upgrade_badges:
        score += 12
    if ai_win_score is not None and ai_win_score >= 8:
        score += 10
    score = min(100, score)

    return (
        EvaluatedProject(
            project_id=pid,
            title=title,
            url=url,
            age_minutes=age_min,
            bid_count=bid_count,
            bid_avg=bid_avg,
            budget_min=bmin,
            budget_max=bmax,
            currency_code=cur_code,
            currency_sign=cur_sign,
            is_hourly=is_hourly,
            keyword_trap=trap,
            category=category,
            suggested_bid=sug_bid,
            m1_amount=m1,
            m2_amount=m2,
            draft=draft,
            score=score,
            owner_summary=owner_summary,
            payment_verified=pay_ver,
            deposit_made=dep_made,
            upgrade_badges=upgrade_badges,
            ai_win_score=ai_win_score,
            ai_verdict=ai_verdict,
        ),
        "ok",
    )


# ---------------------------------------------------------------------------
# Telegram Alert Formatting & Sender
# ---------------------------------------------------------------------------


def format_telegram_message(ev: EvaluatedProject) -> str:
    rate_suffix = "/hr" if ev.is_hourly else ""
    budget_str = f"{ev.currency_sign}{ev.budget_min:,.0f}–{ev.budget_max:,.0f} {ev.currency_code}{rate_suffix}"
    avg_str = f"{ev.currency_sign}{ev.bid_avg:,.0f} {ev.currency_code}" if ev.bid_avg else "N/A"
    sug_str = f"{ev.currency_sign}{ev.suggested_bid:,.0f} {ev.currency_code}{rate_suffix}"

    lines = [
        f"🎯 <b>NEW MATCH ({ev.score}/100)</b> — <i>{ev.age_minutes:.0f}m ago</i>",
        f"<b>{html.escape(ev.title)}</b>",
        "",
        f"💰 <b>Budget:</b> {html.escape(budget_str)} (Avg: {html.escape(avg_str)})",
        f"📊 <b>Bids:</b> {ev.bid_count} | 🏷 <b>Category:</b> {ev.category}",
        f"⚡ <b>Suggested Bid:</b> {html.escape(sug_str)}"
        + ("" if ev.is_hourly else f" (M1: {ev.currency_sign}{ev.m1_amount:,.0f} / M2: {ev.currency_sign}{ev.m2_amount:,.0f})"),
    ]
    if ev.keyword_trap:
        lines.append(f"🔑 <b>KEYWORD TRAP DETECTED:</b> <code>{html.escape(ev.keyword_trap)}</code>")
    if ev.upgrade_badges:
        lines.append(f"🏅 <b>Paid Client Badges:</b> {html.escape(ev.upgrade_badges)}")
    if ev.owner_summary:
        lines.append(f"👤 <b>Client:</b> {html.escape(ev.owner_summary)}")
    if ev.ai_win_score is not None:
        lines.append(f"🧠 <b>AI Fit:</b> {ev.ai_win_score}/10 — <i>{html.escape(ev.ai_verdict or '')}</i>")

    verify_hint = (
        ""
        if ev.owner_summary
        else "⚠️ <i>Check Payment Verified / Deposit Made before clicking Place Bid!</i>"
    )
    lines.extend(
        [
            "",
            f"💵 <b>Bid:</b> <code>{ev.suggested_bid:,.0f}</code> {ev.currency_code}{rate_suffix}"
            + ("" if ev.is_hourly else f" | <b>M1:</b> <code>{ev.m1_amount:,.0f}</code> | <b>M2:</b> <code>{ev.m2_amount:,.0f}</code>"),
        ]
    )
    if verify_hint:
        lines.append(verify_hint)
    lines.extend(
        [
            "",
            "📋 <b>Tap Box Below to Copy Proposal:</b>",
            f"<pre>{html.escape(ev.draft)}</pre>",
        ]
    )
    return "\n".join(lines)


def send_telegram_alert(text_html: str, project_url: str | None = None) -> None:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        raise RuntimeError("Missing TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID in .env")

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload: dict[str, Any] = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text_html,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if project_url:
        payload["reply_markup"] = {
            "inline_keyboard": [
                [{"text": "🚀 Open Project & Place Bid", "url": project_url}]
            ]
        }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        res = json.loads(resp.read().decode("utf-8"))
        if not res.get("ok"):
            raise RuntimeError(f"Telegram API error: {res}")


def process_telegram_commands(conn: sqlite3.Connection) -> bool:
    """Reads commands sent by Amir from Telegram (/pause, /resume, /maxbids N, /maxage N, /verified on|off, /status).
    Returns True if bot is currently paused."""
    global MAX_BIDS, MAX_AGE_MINUTES, REQUIRE_PAYMENT_OR_DEPOSIT, MIN_AI_SCORE
    MAX_BIDS = int(get_setting(conn, "max_bids", str(MAX_BIDS)))
    MAX_AGE_MINUTES = int(get_setting(conn, "max_age", str(MAX_AGE_MINUTES)))
    MIN_AI_SCORE = int(get_setting(conn, "min_ai_score", str(MIN_AI_SCORE)))
    REQUIRE_PAYMENT_OR_DEPOSIT = get_setting(conn, "require_verified", str(REQUIRE_PAYMENT_OR_DEPOSIT).lower()) == "true"
    paused = get_setting(conn, "paused", "false") == "true"

    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return paused

    last_uid = int(get_setting(conn, "last_update_id", "0"))
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getUpdates?offset={last_uid + 1}&timeout=0"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for upd in data.get("result") or []:
            uid = int(upd.get("update_id", 0))
            if uid > last_uid:
                last_uid = uid
            msg = upd.get("message") or {}
            chat_id = str((msg.get("chat") or {}).get("id", ""))
            if chat_id != TELEGRAM_CHAT_ID:
                continue
            text = (msg.get("text") or "").strip()
            if not text.startswith("/"):
                continue
            parts = text.split()
            cmd = parts[0].lower().split("@")[0]

            if cmd == "/pause":
                paused = True
                set_setting(conn, "paused", "true")
                send_telegram_alert("⏸ <b>Sniper Paused.</b> Send <code>/resume</code> anytime to restart alerts.")
            elif cmd == "/resume":
                paused = False
                set_setting(conn, "paused", "false")
                send_telegram_alert("▶️ <b>Sniper Resumed!</b> Watching for fresh matching projects.")
            elif cmd == "/maxbids" and len(parts) == 2 and parts[1].isdigit():
                val = max(5, min(100, int(parts[1])))
                MAX_BIDS = val
                set_setting(conn, "max_bids", str(val))
                send_telegram_alert(f"⚙️ <b>MAX_BIDS updated to {val}</b> (Keyword-trap limit: {MAX_BIDS_WITH_TRAP}).")
            elif cmd == "/maxage" and len(parts) == 2 and parts[1].isdigit():
                val = max(10, min(720, int(parts[1])))
                MAX_AGE_MINUTES = val
                set_setting(conn, "max_age", str(val))
                send_telegram_alert(f"⚙️ <b>MAX_AGE_MINUTES updated to {val}m</b>.")
            elif cmd == "/verified" and len(parts) == 2 and parts[1].lower() in ("on", "off"):
                REQUIRE_PAYMENT_OR_DEPOSIT = parts[1].lower() == "on"
                set_setting(conn, "require_verified", str(REQUIRE_PAYMENT_OR_DEPOSIT).lower())
                lbl = "ON (Payment Verified / Deposit Made only)" if REQUIRE_PAYMENT_OR_DEPOSIT else "OFF (All clients)"
                send_telegram_alert(f"🛡 <b>Verified-Client Filter:</b> {lbl}")
            elif cmd == "/minscore" and len(parts) == 2 and parts[1].isdigit():
                val = max(1, min(10, int(parts[1])))
                MIN_AI_SCORE = val
                set_setting(conn, "min_ai_score", str(val))
                send_telegram_alert(f"🧠 <b>AI Judge threshold updated to {val}/10</b> (only projects ≥ {val}/10 will alert).")
            elif cmd == "/mybids":
                bids = fetch_my_recent_bids(limit=5)
                if not bids:
                    send_telegram_alert("📭 No recent bids found (or Freelancer token not configured).")
                else:
                    blines = ["📋 <b>Your Last 5 Freelancer Bids (@amirt60)</b>\n"]
                    for b in bids:
                        proj = b.get("_project") or {}
                        ptitle = (proj.get("title") or f"Project #{b.get('project_id')}")[:55]
                        amt = b.get("amount", 0)
                        cur = (proj.get("currency") or {}).get("code", "")
                        aw = b.get("award_status")
                        st = "🏆 AWARDED" if aw == "awarded" else ("❌ Revoked" if aw == "revoked" else "⏳ Pending")
                        blines.append(f"• <b>{html.escape(ptitle)}</b> — {amt:,.0f} {cur} ({st})")
                    send_telegram_alert("\n".join(blines))
            elif cmd in ("/status", "/help"):
                seen_cnt = conn.execute("SELECT COUNT(*) FROM seen_projects").fetchone()[0]
                state = "⏸ PAUSED" if paused else "✅ ACTIVE (24/7)"
                ai_state = f"🤖 Gemini ({GEMINI_MODEL}, min {MIN_AI_SCORE}/10)" if GEMINI_API_KEY else "📝 Local Templates"
                auth_state = "✅ Connected (@amirt60)" if FREELANCER_OAUTH_TOKEN else "⏳ Public API only"
                send_telegram_alert(
                    f"📊 <b>Freelancer Sniper Status</b>\n"
                    f"• State: <b>{state}</b>\n"
                    f"• Freelancer Auth: <b>{auth_state}</b>\n"
                    f"• Max Bids: <b>{MAX_BIDS}</b> (Trap: {MAX_BIDS_WITH_TRAP})\n"
                    f"• Max Age: <b>{MAX_AGE_MINUTES}m</b>\n"
                    f"• AI Judge & Writer: <b>{ai_state}</b>\n"
                    f"• Deduplicated Projects Tracked: <b>{seen_cnt}</b>\n\n"
                    f"<b>Commands:</b>\n"
                    f"<code>/status</code> · <code>/mybids</code> · <code>/pause</code> · <code>/resume</code>\n"
                    f"<code>/maxbids 35</code> · <code>/maxage 60</code> · <code>/minscore 7</code>"
                )
        set_setting(conn, "last_update_id", str(last_uid))
    except Exception as e:
        log.warning("Telegram command poll skipped: %s", e)
    return paused


# ---------------------------------------------------------------------------
# Main Loop & Dry-Run CLI
# ---------------------------------------------------------------------------


def run_once(conn: sqlite3.Connection, dry_run: bool = False, seed_only: bool = False) -> int:
    now_ts = time.time()
    projects = fetch_active_projects(limit=30)
    already_bid_ids = {int(b.get("project_id", 0)) for b in fetch_my_recent_bids(limit=25)} if not seed_only else set()
    sent = 0
    for p in projects:
        pid = int(p.get("id", 0))
        title = (p.get("title") or "").strip()
        if not pid or not title:
            continue
        if pid in already_bid_ids or is_seen(conn, pid, title):
            continue

        if seed_only:
            mark_seen(conn, pid, title)
            continue

        ev, reason = evaluate_project(p, now_ts)
        mark_seen(conn, pid, title)

        if ev is None:
            log.debug("Skipped #%s (%s): %s", pid, title[:45], reason)
            continue

        msg = format_telegram_message(ev)
        if dry_run:
            print("=" * 72)
            print(re.sub(r"<[^>]+>", "", html.unescape(msg)))
            sent += 1
        else:
            send_telegram_alert(msg, project_url=ev.url)
            conn.execute(
                "INSERT OR IGNORE INTO alerts (project_id, title, category, ai_score, bid_count, sent_at) VALUES (?,?,?,?,?,?)",
                (ev.project_id, ev.title, ev.category, ev.ai_win_score, ev.bid_count, int(time.time())),
            )
            conn.commit()
            log.info("ALERT SENT -> #%s | %s (%s bids, %.0fm ago)", ev.project_id, ev.title, ev.bid_count, ev.age_minutes)
            sent += 1
            time.sleep(1.0)
    return sent


def maybe_send_daily_digest(conn: sqlite3.Connection) -> None:
    """Once per day (~07:00 Sofia / 05:00 UTC): alerts sent, your bids and awards."""
    now = time.gmtime()
    today = time.strftime("%Y-%m-%d", now)
    if now.tm_hour < 5 or get_setting(conn, "last_digest", "") == today:
        return
    since = int(time.time()) - 86400
    rows = conn.execute(
        "SELECT COUNT(*), COALESCE(AVG(ai_score),0), COALESCE(AVG(bid_count),0) FROM alerts WHERE sent_at >= ?",
        (since,),
    ).fetchone()
    cats = conn.execute(
        "SELECT category, COUNT(*) FROM alerts WHERE sent_at >= ? GROUP BY category ORDER BY 2 DESC", (since,)
    ).fetchall()
    bids = fetch_my_recent_bids(limit=50)
    day_bids = [b for b in bids if float(b.get("time_submitted") or 0) >= since]
    awarded = [b for b in bids if b.get("award_status") == "awarded"]
    cat_txt = ", ".join(f"{c}:{n}" for c, n in cats) or "-"
    send_telegram_alert(
        "🗞 <b>Daily Sniper Digest (last 24h)</b>\n"
        f"• Alerts sent: <b>{rows[0]}</b> (avg AI {rows[1]:.1f}/10, avg bids {rows[2]:.0f})\n"
        f"• Categories: {html.escape(cat_txt)}\n"
        f"• Your bids in last 24h: <b>{len(day_bids)}</b>\n"
        f"• Awarded (recent 50 bids): <b>{len(awarded)}</b>\n\n"
        + ("💡 0 alerts: try <code>/minscore 6</code> or <code>/maxbids 35</code>." if rows[0] == 0 else "🎯 Bid fast on the top-scored ones!")
    )
    set_setting(conn, "last_digest", today)


def main() -> None:
    dry_run = "--dry-run" in sys.argv
    loop_secs = 0
    if "--loop" in sys.argv:
        try:
            loop_secs = int(sys.argv[sys.argv.index("--loop") + 1])
        except (IndexError, ValueError):
            loop_secs = 270
    once = "--once" in sys.argv or dry_run or loop_secs > 0
    conn = init_db()

    if dry_run:
        log.info("Running LIVE DRY-RUN against Freelancer.com official API (MAX_BIDS=%s, MAX_AGE=%sm)...", MAX_BIDS, MAX_AGE_MINUTES)
        count = run_once(conn, dry_run=True)
        log.info("Dry-run complete: %d matching project(s) found.", count)
        return

    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        log.error("Please configure TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in %s first!", ENV_PATH)
        sys.exit(1)

    # First-run safety: if DB is empty, seed older listings without flooding phone
    cur = conn.execute("SELECT COUNT(*) FROM seen_projects")
    if cur.fetchone()[0] == 0:
        log.info("First startup: seeding current seen_projects.db so old listings don't flood Telegram...")
        run_once(conn, seed_only=True)
        send_telegram_alert(
            "✅ <b>Freelancer Alert Sniper Started!</b>\n"
            f"Polling every <b>{POLL_INTERVAL_SECONDS}s</b> | Max bids: <b>{MAX_BIDS}</b> (or {MAX_BIDS_WITH_TRAP} with Keyword Trap) | Max age: <b>{MAX_AGE_MINUTES}m</b>."
        )

    backoff = POLL_INTERVAL_SECONDS
    deadline = time.time() + loop_secs
    while True:
        try:
            paused = process_telegram_commands(conn)
            if paused:
                log.info("Sniper is PAUSED via /pause command. Skipping project poll.")
            else:
                sent = run_once(conn, dry_run=False)
                log.info("Poll OK (alerts sent: %d).", sent)
            maybe_send_daily_digest(conn)
            backoff = POLL_INTERVAL_SECONDS
        except urllib.error.HTTPError as e:
            backoff = min(backoff * 2, 600)
            log.warning("HTTP %s from API. Backing off %ds.", e.code, backoff)
        except Exception as e:
            backoff = min(backoff * 2, 300)
            log.warning("Error during poll: %s. Retrying in %ds.", e, backoff)

        if loop_secs > 0:
            wait = min(backoff, 60)
            if time.time() + wait >= deadline:
                break
            time.sleep(wait)
            continue
        if once:
            break
        time.sleep(backoff)


if __name__ == "__main__":
    main()
