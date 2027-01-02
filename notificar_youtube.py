#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 DFD (dfdx047)
"""DFD Security — YouTube Notifier para Discord.

Recursos principais:
- Detecção rápida e resiliente de vídeos novos no YouTube combinando:
  1. YouTube Data API v3 via playlistItems (opcional, 1 unidade/chamada — nunca search.list);
  2. Feed Atom/RSS oficial do canal com cache-busting, timeout explícito e retry com backoff;
  3. Páginas públicas do canal (/videos, /shorts e /streams) via ytInitialData como fonte
     rápida de baixa latência (elimina o atraso de 10-15 min e os 503 intermitentes do RSS).
- Persistência atômica local em state.json (últimos N video_ids, fsync + os.replace) com
  inicialização segura (seed sem floodar vídeos antigos) e gravação somente após HTTP 2xx.
- Envio garantido no Discord com @everyone em `content` + `allowed_mentions: {"parse": ["everyone"]}`,
  tratamento de rate limit (HTTP 429 com retry_after) e retries em erros 5xx/rede.
- Lockfile exclusivo (fcntl.flock), logs estruturados com rotação (RotatingFileHandler) e
  modo daemon contínuo (--loop) com desligamento gracioso em SIGTERM/SIGINT.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import random
import re
import signal
import sys
import time
from datetime import datetime, timedelta, timezone
from typing import Any
import xml.etree.ElementTree as ET

import requests

BASE_DIR = Path(__file__).resolve().parent

try:
    from dotenv import load_dotenv

    load_dotenv(BASE_DIR / ".env")
except ImportError:
    pass


# --- Constantes padrão ---
DISCORD_API_BASE = "https://discord.com/api/v10"
YOUTUBE_RSS_URL = "https://www.youtube.com/feeds/videos.xml"
YOUTUBE_API_PLAYLIST_ITEMS_URL = "https://www.googleapis.com/youtube/v3/playlistItems"
YOUTUBE_CHANNEL_TAB_URL = "https://www.youtube.com/channel/{channel_id}/{tab}?hl=pt-BR"

USER_AGENT_API = "DFD-Security-YouTubeNotifier/2.0"
USER_AGENT_BROWSER = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
# Cookie SOCS evita tela de consentimento da UE ao ler a página pública do canal
YOUTUBE_CONSENT_COOKIES = {"SOCS": "CAESEwgDEgk0ODE3Nzk3MjQaAnB0IAEaBgiA_LyaBg"}

REQUEST_TIMEOUT = 15
MAX_HTTP_RETRIES = 3
RETRY_BASE_SECONDS = 2.0

ATOM_NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "yt": "http://www.youtube.com/xml/schemas/2015",
}

# Bitmasks de permissões do Discord
PERM_ADMINISTRATOR = 0x8
PERM_VIEW_CHANNEL = 0x400
PERM_SEND_MESSAGES = 0x800
PERM_MANAGE_MESSAGES = 0x2000
PERM_EMBED_LINKS = 0x4000
PERM_READ_MESSAGE_HISTORY = 0x10000
PERM_MENTION_EVERYONE = 0x20000

LOGGER = logging.getLogger("dfd_youtube_notifier")

_STOP_REQUESTED = False


def _handle_signal(signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    LOGGER.info("Sinal %s recebido. Encerrando após o ciclo atual...", signum)


def env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "sim", "on"}


def env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        LOGGER.warning("Valor inválido para %s=%r; usando padrão %d.", name, raw, default)
        return default


def get_required_env(name: str) -> str:
    value = (os.getenv(name) or "").strip()
    if not value:
        raise SystemExit(f"Erro: variável de ambiente obrigatória '{name}' não configurada.")
    return value


def setup_logging(log_file: Path, verbose: bool = False) -> None:
    """Configura log estruturado com data/hora em stdout + arquivo rotativo."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    level = logging.DEBUG if verbose else logging.INFO

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    LOGGER.setLevel(level)
    LOGGER.handlers.clear()
    LOGGER.propagate = False

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setLevel(level)
    stream_handler.setFormatter(formatter)
    LOGGER.addHandler(stream_handler)

    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=5 * 1024 * 1024,  # 5 MB por arquivo
        backupCount=5,  # Máx ~30 MB em disco
        encoding="utf-8",
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(formatter)
    LOGGER.addHandler(file_handler)


# --- Lockfile para evitar execuções simultâneas ---


class ExclusiveLock:
    """Mantém um lock exclusivo não-bloqueante em disco."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fp: Any = None

    def acquire(self) -> bool:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._fp = open(self.lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(self._fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fp.seek(0)
            self._fp.truncate()
            self._fp.write(f"{os.getpid()}\n")
            self._fp.flush()
            return True
        except BlockingIOError:
            self._fp.close()
            self._fp = None
            return False

    def release(self) -> None:
        if self._fp is not None:
            try:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            finally:
                self._fp.close()
                self._fp = None


# --- Persistência atômica local (state.json) ---


def load_state(state_path: Path) -> dict[str, Any] | None:
    """Carrega state.json. Retorna None se o arquivo ainda não existir."""
    if not state_path.exists():
        return None
    try:
        with open(state_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("notified_ids"), list):
            raise ValueError("Estrutura de state.json inválida")
        # Normaliza mantendo apenas strings únicas preservando ordem
        seen: set[str] = set()
        clean_ids: list[str] = []
        for vid in data["notified_ids"]:
            if isinstance(vid, str) and vid.strip() and vid.strip() not in seen:
                v = vid.strip()
                seen.add(v)
                clean_ids.append(v)
        data["notified_ids"] = clean_ids
        return data
    except Exception as exc:
        LOGGER.error("Falha ao ler %s (%s). Tratando como corrompido.", state_path, exc)
        backup = state_path.with_suffix(f".corrupted.{int(time.time())}.json")
        try:
            os.replace(state_path, backup)
            LOGGER.warning("Arquivo corrompido movido para %s.", backup)
        except OSError:
            pass
        return None


def save_state_atomic(state_path: Path, notified_ids: list[str], max_ids: int = 100) -> dict[str, Any]:
    """Grava state.json de forma atômica (tmp + fsync + os.replace)."""
    state_path.parent.mkdir(parents=True, exist_ok=True)

    # Deduplica preservando os mais recentes no final da lista
    dedup: list[str] = []
    seen: set[str] = set()
    for vid in notified_ids:
        v = vid.strip()
        if v and v not in seen:
            seen.add(v)
            dedup.append(v)
    if len(dedup) > max_ids:
        dedup = dedup[-max_ids:]

    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "schema_version": 1,
        "updated_at": now_iso,
        "notified_ids": dedup,
    }

    tmp_path = state_path.with_name(f"{state_path.name}.tmp.{os.getpid()}")
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())

    os.replace(tmp_path, state_path)

    # Garante durabilidade da entrada de diretório em queda de energia
    try:
        dir_fd = os.open(str(state_path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass

    return payload


# --- HTTP com timeout explícito, retry e backoff exponencial ---


def http_request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    *,
    max_retries: int = MAX_HTTP_RETRIES,
    timeout: int = REQUEST_TIMEOUT,
    retry_statuses: tuple[int, ...] = (429, 500, 502, 503, 504),
    label: str = "HTTP",
    sleep_fn: Any = time.sleep,
    **kwargs: Any,
) -> requests.Response:
    """Executa requisição HTTP com retry + backoff exponencial e respeito a 429 retry_after."""
    last_exc: Exception | None = None
    last_resp: requests.Response | None = None

    for attempt in range(1, max_retries + 1):
        try:
            resp = session.request(method, url, timeout=timeout, **kwargs)
            last_resp = resp

            if resp.status_code == 429:
                wait = _parse_retry_after(resp)
                if attempt < max_retries:
                    LOGGER.warning(
                        "[%s] Rate limit HTTP 429 (tentativa %d/%d). Aguardando %.2fs...",
                        label,
                        attempt,
                        max_retries,
                        wait,
                    )
                    sleep_fn(wait)
                    continue
                return resp

            if resp.status_code in retry_statuses:
                if attempt < max_retries:
                    wait = RETRY_BASE_SECONDS * (2 ** (attempt - 1)) + random.uniform(0.1, 0.6)
                    LOGGER.warning(
                        "[%s] HTTP %d transitório (tentativa %d/%d). Retry em %.2fs...",
                        label,
                        resp.status_code,
                        attempt,
                        max_retries,
                        wait,
                    )
                    sleep_fn(wait)
                    continue
                return resp

            return resp

        except requests.RequestException as exc:
            last_exc = exc
            if attempt < max_retries:
                wait = RETRY_BASE_SECONDS * (2 ** (attempt - 1)) + random.uniform(0.1, 0.6)
                LOGGER.warning(
                    "[%s] Erro de rede %s (tentativa %d/%d). Retry em %.2fs...",
                    label,
                    exc.__class__.__name__,
                    attempt,
                    max_retries,
                    wait,
                )
                sleep_fn(wait)
                continue
            raise

    if last_resp is not None:
        return last_resp
    assert last_exc is not None
    raise last_exc


def _parse_retry_after(resp: requests.Response) -> float:
    """Extrai tempo de espera do body JSON (Discord) ou header Retry-After."""
    wait = 2.0
    try:
        body = resp.json()
        if isinstance(body, dict) and body.get("retry_after") is not None:
            wait = float(body["retry_after"])
            return min(max(wait + 0.25, 0.5), 60.0)
    except Exception:
        pass

    header_val = resp.headers.get("Retry-After")
    if header_val:
        try:
            wait = float(header_val)
        except ValueError:
            wait = 2.0
    return min(max(wait + 0.25, 0.5), 60.0)


# --- Fontes de detecção do YouTube ---


def fetch_videos_from_rss(
    session: requests.Session,
    youtube_channel_id: str,
    *,
    sleep_fn: Any = time.sleep,
) -> list[dict[str, Any]]:
    """Lê o feed Atom/RSS oficial do canal com cache-busting e retry."""
    params = {
        "channel_id": youtube_channel_id,
        "_cb": str(int(time.time())),
    }
    resp = http_request_with_retry(
        session,
        "GET",
        YOUTUBE_RSS_URL,
        params=params,
        headers={
            "User-Agent": USER_AGENT_API,
            "Cache-Control": "no-cache, no-store, max-age=0",
            "Pragma": "no-cache",
        },
        label="YouTube-RSS",
        sleep_fn=sleep_fn,
    )
    if not resp.ok:
        raise RuntimeError(f"YouTube RSS retornou HTTP {resp.status_code}")

    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError as exc:
        raise RuntimeError(f"XML malformado do YouTube RSS: {exc}") from exc

    videos: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ATOM_NS):
        video_id_el = entry.find("yt:videoId", ATOM_NS)
        title_el = entry.find("atom:title", ATOM_NS)
        published_el = entry.find("atom:published", ATOM_NS)
        link_el = entry.find("atom:link[@rel='alternate']", ATOM_NS)

        if video_id_el is None or not (video_id_el.text or "").strip():
            continue

        video_id = video_id_el.text.strip()
        titulo = (title_el.text or "Sem título").strip() if title_el is not None else "Sem título"
        link = (
            link_el.attrib.get("href", "").strip()
            if link_el is not None
            else f"https://www.youtube.com/watch?v={video_id}"
        ) or f"https://www.youtube.com/watch?v={video_id}"

        published_dt: datetime | None = None
        if published_el is not None and (published_el.text or "").strip():
            try:
                published_dt = datetime.fromisoformat(published_el.text.strip().replace("Z", "+00:00"))
                if published_dt.tzinfo is None:
                    published_dt = published_dt.replace(tzinfo=timezone.utc)
            except ValueError:
                published_dt = None

        videos.append(
            {
                "video_id": video_id,
                "titulo": titulo,
                "link": link,
                "published_dt": published_dt,
                "published_text": published_dt.strftime("%Y-%m-%d %H:%M UTC") if published_dt else "",
                "is_short": "/shorts/" in link.lower(),
                "is_live": False,
                "is_upcoming": False,
                "source": "rss",
                "recent_hint": None,
            }
        )
    return videos


def fetch_videos_from_youtube_api(
    session: requests.Session,
    youtube_channel_id: str,
    api_key: str,
    *,
    sleep_fn: Any = time.sleep,
) -> list[dict[str, Any]]:
    """Consulta playlistItems da playlist de uploads (UU...) — custa apenas 1 unidade de cota."""
    if not youtube_channel_id.startswith("UC"):
        return []
    uploads_playlist_id = "UU" + youtube_channel_id[2:]
    resp = http_request_with_retry(
        session,
        "GET",
        YOUTUBE_API_PLAYLIST_ITEMS_URL,
        params={
            "part": "snippet",
            "playlistId": uploads_playlist_id,
            "maxResults": 15,
            "key": api_key,
        },
        headers={"User-Agent": USER_AGENT_API},
        label="YouTube-API",
        sleep_fn=sleep_fn,
    )
    if not resp.ok:
        raise RuntimeError(f"YouTube API playlistItems retornou HTTP {resp.status_code}")

    data = resp.json()
    videos: list[dict[str, Any]] = []
    for item in data.get("items") or []:
        snippet = item.get("snippet") or {}
        res = snippet.get("resourceId") or {}
        video_id = (res.get("videoId") or "").strip()
        if not video_id:
            continue
        titulo = (snippet.get("title") or "Sem título").strip()
        pub_raw = (snippet.get("publishedAt") or "").strip()
        published_dt: datetime | None = None
        if pub_raw:
            try:
                published_dt = datetime.fromisoformat(pub_raw.replace("Z", "+00:00"))
                if published_dt.tzinfo is None:
                    published_dt = published_dt.replace(tzinfo=timezone.utc)
            except ValueError:
                published_dt = None

        videos.append(
            {
                "video_id": video_id,
                "titulo": titulo,
                "link": f"https://www.youtube.com/watch?v={video_id}",
                "published_dt": published_dt,
                "published_text": published_dt.strftime("%Y-%m-%d %H:%M UTC") if published_dt else "",
                "is_short": False,
                "is_live": False,
                "is_upcoming": False,
                "source": "youtube_api",
                "recent_hint": None,
            }
        )
    return videos


_UPCOMING_KEYWORDS = (
    "estreia",
    "estreia em",
    "agendado",
    "programado",
    "em breve",
    "upcoming",
    "premieres",
    "scheduled",
    "aguardando",
    "waiting",
)

_LIVE_KEYWORDS = (
    "ao vivo",
    "transmitindo agora",
    "assistindo",
    "live",
    "watching",
)


def parse_relative_age_hours(texts: list[str]) -> tuple[float | None, bool, bool]:
    """Analisa textos de metadados PT-BR/EN para estimar idade (horas), live e upcoming.

    Retorna: (idade_estimada_horas | None, is_live, is_upcoming)
    """
    joined = " | ".join(texts).lower()

    is_upcoming = any(kw in joined for kw in _UPCOMING_KEYWORDS)
    is_live = (not is_upcoming) and any(kw in joined for kw in _LIVE_KEYWORDS)
    if is_live:
        return 0.0, True, False

    for raw in texts:
        t = raw.lower().strip()
        # Padrões PT-BR: "há 5 minutos", "há 2 horas", "há 1 dia", "há 3 semanas", "há 1 mês", "há 2 anos"
        # Padrões EN: "5 minutes ago", "2 hours ago", "1d ago", "3w ago", "1mo ago", "2y ago"
        m = re.search(
            r"(\d+)\s*(segundos?|seg|seconds?|secs?|s\b|minutos?|min|minutes?|mins?|m\b|"
            r"horas?|hours?|hrs?|h\b|dias?|days?|d\b|semanas?|weeks?|w\b|"
            r"m[eê]s(?:es)?|months?|mo\b|anos?|years?|y\b)",
            t,
        )
        if not m:
            continue
        # Ignora contagem de visualizações (ex.: "3,3 mil visualizações", "52K")
        if any(vw in t for vw in ("visualiza", "view", "mil")):
            if "há " not in t and "ago" not in t:
                continue

        qty = int(m.group(1))
        unit = m.group(2)
        if unit.startswith(("seg", "sec")) or unit == "s":
            return qty / 3600.0, False, is_upcoming
        if unit.startswith("min") or unit == "m":
            return qty / 60.0, False, is_upcoming
        if unit.startswith(("hora", "hour", "hr")) or unit == "h":
            return float(qty), False, is_upcoming
        if unit.startswith(("dia", "day")) or unit == "d":
            return float(qty * 24), False, is_upcoming
        if unit.startswith(("semana", "week")) or unit == "w":
            return float(qty * 24 * 7), False, is_upcoming
        if unit.startswith(("mês", "mes", "month", "mo")):
            return float(qty * 24 * 30), False, is_upcoming
        if unit.startswith(("ano", "year")) or unit == "y":
            return float(qty * 24 * 365), False, is_upcoming

    return None, False, is_upcoming


def _extract_yt_initial_data(html: str) -> dict[str, Any] | None:
    patterns = (
        r"var ytInitialData\s*=\s*(\{.*?\});\s*</script>",
        r'window\["ytInitialData"\]\s*=\s*(\{.*?\});\s*</script>',
    )
    for pat in patterns:
        m = re.search(pat, html, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(1))
            except json.JSONDecodeError:
                return None
    return None


def _find_selected_tab(data: dict[str, Any], expected_tab: str) -> dict[str, Any] | None:
    """Retorna a aba selecionada somente se corresponder à aba solicitada (videos/shorts/streams)."""
    tabs = (
        (data.get("contents") or {})
        .get("twoColumnBrowseResultsRenderer", {})
        .get("tabs", [])
    )
    for entry in tabs:
        tr = entry.get("tabRenderer")
        if not isinstance(tr, dict) or not tr.get("selected"):
            continue
        url = (
            ((tr.get("endpoint") or {}).get("commandMetadata") or {})
            .get("webCommandMetadata", {})
            .get("url", "")
            .lower()
        )
        title = (tr.get("title") or "").strip().lower()
        if expected_tab == "videos" and ("/videos" in url or title in {"vídeos", "videos"}):
            return tr
        if expected_tab == "shorts" and ("/shorts" in url or title == "shorts"):
            return tr
        if expected_tab == "streams" and (
            "/streams" in url or title in {"ao vivo", "live", "streams"}
        ):
            return tr
    return None


def _extract_badges(obj: Any) -> list[str]:
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "thumbnailBadgeViewModel" in node:
                b = node["thumbnailBadgeViewModel"] or {}
                for key in ("badgeStyle", "text"):
                    val = b.get(key)
                    if isinstance(val, str) and val.strip():
                        found.append(val.strip())
            if "thumbnailOverlayTimeStatusRenderer" in node:
                r = node["thumbnailOverlayTimeStatusRenderer"] or {}
                style = r.get("style")
                txt = (r.get("text") or {}).get("simpleText")
                if style:
                    found.append(str(style))
                if txt:
                    found.append(str(txt))
            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return found


def fetch_videos_from_channel_tab(
    session: requests.Session,
    youtube_channel_id: str,
    tab: str,
    *,
    sleep_fn: Any = time.sleep,
) -> list[dict[str, Any]]:
    """Extrai os vídeos mais recentes da aba pública do canal (baixa latência)."""
    url = YOUTUBE_CHANNEL_TAB_URL.format(channel_id=youtube_channel_id, tab=tab)
    resp = http_request_with_retry(
        session,
        "GET",
        url,
        headers={
            "User-Agent": USER_AGENT_BROWSER,
            "Accept-Language": "pt-BR,pt;q=0.9",
            "Cache-Control": "no-cache",
        },
        cookies=YOUTUBE_CONSENT_COOKIES,
        label=f"YouTube-/{tab}",
        sleep_fn=sleep_fn,
    )
    if not resp.ok:
        raise RuntimeError(f"Página /{tab} retornou HTTP {resp.status_code}")

    data = _extract_yt_initial_data(resp.text)
    if not data:
        raise RuntimeError(f"ytInitialData não encontrado na página /{tab}")

    selected_tab = _find_selected_tab(data, tab)
    if not selected_tab:
        # Ex.: canal não tem aba /streams e o YouTube redirecionou para Início
        LOGGER.debug("Aba /%s não disponível neste canal (redirecionou).", tab)
        return []

    videos: list[dict[str, Any]] = []
    seen: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "lockupViewModel" in node:
                lm = node["lockupViewModel"] or {}
                vid = (lm.get("contentId") or "").strip()
                if vid and vid not in seen:
                    seen.add(vid)
                    meta = (lm.get("metadata") or {}).get("lockupMetadataViewModel") or {}
                    titulo = ((meta.get("title") or {}).get("content") or "Sem título").strip()
                    rows = (
                        ((meta.get("metadata") or {}).get("contentMetadataViewModel") or {})
                        .get("metadataRows")
                        or []
                    )
                    texts = [
                        part["text"]["content"].strip()
                        for row in rows
                        for part in (row.get("metadataParts") or [])
                        if isinstance((part.get("text") or {}).get("content"), str)
                        and part["text"]["content"].strip()
                    ]
                    badges = _extract_badges(lm)
                    age_hours, is_live, is_upcoming = parse_relative_age_hours(texts + badges)
                    if any("UPCOMING" in b.upper() for b in badges):
                        is_upcoming = True
                    if any("LIVE" in b.upper() for b in badges) and not is_upcoming:
                        is_live = True
                        age_hours = 0.0
                    videos.append(
                        {
                            "video_id": vid,
                            "titulo": titulo,
                            "link": f"https://www.youtube.com/watch?v={vid}",
                            "published_dt": None,
                            "published_text": " | ".join(texts) or f"via /{tab}",
                            "is_short": False,
                            "is_live": is_live,
                            "is_upcoming": is_upcoming,
                            "source": f"html_{tab}",
                            "recent_hint": age_hours,
                        }
                    )
                return

            if "shortsLockupViewModel" in node:
                sm = node["shortsLockupViewModel"] or {}
                vid = (
                    (
                        ((sm.get("onTap") or {}).get("innertubeCommand") or {}).get(
                            "reelWatchEndpoint"
                        )
                        or {}
                    ).get("videoId")
                    or ""
                ).strip()
                if vid and vid not in seen:
                    seen.add(vid)
                    titulo = (
                        ((sm.get("overlayMetadata") or {}).get("primaryText") or {}).get("content")
                        or "Novo Short"
                    ).strip()
                    videos.append(
                        {
                            "video_id": vid,
                            "titulo": titulo,
                            "link": f"https://www.youtube.com/shorts/{vid}",
                            "published_dt": None,
                            "published_text": "via /shorts",
                            "is_short": True,
                            "is_live": False,
                            "is_upcoming": False,
                            "source": "html_shorts",
                            "recent_hint": 0.0 if len(videos) < 3 else None,
                        }
                    )
                return

            if "videoRenderer" in node:
                vr = node["videoRenderer"] or {}
                vid = (vr.get("videoId") or "").strip()
                if vid and vid not in seen:
                    seen.add(vid)
                    titulo = "".join(
                        r.get("text", "") for r in (vr.get("title") or {}).get("runs", [])
                    ).strip() or "Sem título"
                    pub_txt = ((vr.get("publishedTimeText") or {}).get("simpleText") or "").strip()
                    badges = _extract_badges(vr)
                    age_hours, is_live, is_upcoming = parse_relative_age_hours(
                        ([pub_txt] if pub_txt else []) + badges
                    )
                    if "upcomingEventData" in vr:
                        is_upcoming = True
                    videos.append(
                        {
                            "video_id": vid,
                            "titulo": titulo,
                            "link": f"https://www.youtube.com/watch?v={vid}",
                            "published_dt": None,
                            "published_text": pub_txt or f"via /{tab}",
                            "is_short": False,
                            "is_live": is_live,
                            "is_upcoming": is_upcoming,
                            "source": f"html_{tab}",
                            "recent_hint": age_hours,
                        }
                    )
                return

            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(selected_tab)
    return videos


def collect_channel_videos(
    session: requests.Session,
    youtube_channel_id: str,
    *,
    ignorar_shorts: bool = False,
    youtube_api_key: str = "",
    sleep_fn: Any = time.sleep,
) -> tuple[list[dict[str, Any]], int]:
    """Coleta e mescla vídeos de todas as fontes configuradas.

    Retorna (lista_mesclada_mais_recente_primeiro, quantidade_fontes_com_sucesso).
    """
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    sources_ok = 0

    def add_batch(items: list[dict[str, Any]], prefer_metadata: bool = False) -> None:
        for item in items:
            vid = item["video_id"]
            if vid not in merged:
                merged[vid] = dict(item)
                order.append(vid)
            else:
                cur = merged[vid]
                # Se a nova fonte traz data exata (RSS/API), enriquece o registro
                if prefer_metadata or (item["published_dt"] and not cur["published_dt"]):
                    cur["published_dt"] = item["published_dt"] or cur["published_dt"]
                    if item["published_text"]:
                        cur["published_text"] = item["published_text"]
                    if item["titulo"] and item["titulo"] != "Sem título":
                        cur["titulo"] = item["titulo"]
                    if item["link"]:
                        cur["link"] = item["link"]
                if item["is_short"]:
                    cur["is_short"] = True
                if item["is_live"]:
                    cur["is_live"] = True
                if item["is_upcoming"]:
                    cur["is_upcoming"] = True
                if cur["recent_hint"] is None and item["recent_hint"] is not None:
                    cur["recent_hint"] = item["recent_hint"]

    # 1. Opcional: YouTube Data API v3 (playlistItems = 1 unidade)
    if youtube_api_key:
        try:
            api_items = fetch_videos_from_youtube_api(
                session, youtube_channel_id, youtube_api_key, sleep_fn=sleep_fn
            )
            sources_ok += 1
            add_batch(api_items, prefer_metadata=True)
            LOGGER.debug("YouTube API retornou %d vídeo(s).", len(api_items))
        except Exception as exc:
            LOGGER.warning("Falha transitória na YouTube API: %s", exc)

    # 2. Fonte rápida de baixa latência: páginas /videos, /streams e (opcional) /shorts
    tabs = ["videos", "streams"]
    if not ignorar_shorts:
        tabs.append("shorts")

    for tab in tabs:
        try:
            tab_items = fetch_videos_from_channel_tab(
                session, youtube_channel_id, tab, sleep_fn=sleep_fn
            )
            sources_ok += 1
            add_batch(tab_items, prefer_metadata=False)
            LOGGER.debug("Página /%s retornou %d item(ns).", tab, len(tab_items))
        except Exception as exc:
            LOGGER.warning("Falha transitória na página /%s do YouTube: %s", tab, exc)

    # 3. Feed Atom/RSS oficial do canal (enriquece com timestamp ISO exato e atua como fallback)
    try:
        rss_items = fetch_videos_from_rss(session, youtube_channel_id, sleep_fn=sleep_fn)
        sources_ok += 1
        add_batch(rss_items, prefer_metadata=True)
        LOGGER.debug("Feed RSS retornou %d vídeo(s).", len(rss_items))
    except Exception as exc:
        LOGGER.warning("Falha transitória no RSS do YouTube (fallback ativo): %s", exc)

    return [merged[vid] for vid in order], sources_ok


def filter_new_eligible_videos(
    candidates: list[dict[str, Any]],
    notified_ids: set[str],
    *,
    ignorar_shorts: bool,
    janela_maxima_horas: int,
    now_utc: datetime | None = None,
) -> list[dict[str, Any]]:
    """Filtra apenas vídeos realmente novos, elegíveis e publicados dentro da janela.

    Retorna em ordem cronológica (mais antigo novo primeiro, mais recente por último).
    """
    now = now_utc or datetime.now(timezone.utc)
    limite = timedelta(hours=janela_maxima_horas)
    eligible: list[dict[str, Any]] = []

    for vid_info in candidates:
        vid = vid_info["video_id"]
        if vid in notified_ids:
            continue

        if ignorar_shorts and (vid_info.get("is_short") or "/shorts/" in (vid_info.get("link") or "").lower()):
            LOGGER.info("Ignorando Short (%s): %s", vid, vid_info["titulo"])
            continue

        if vid_info.get("is_upcoming"):
            LOGGER.info("Ignorando estreia/live agendada (ainda não iniciada) [%s]: %s", vid, vid_info["titulo"])
            continue

        published_dt: datetime | None = vid_info.get("published_dt")
        if published_dt is not None:
            idade = now - published_dt
            if idade > limite:
                LOGGER.debug(
                    "Ignorando vídeo antigo [%s] (publicado em %s, > %dh).",
                    vid,
                    published_dt.strftime("%Y-%m-%d %H:%M UTC"),
                    janela_maxima_horas,
                )
                continue
            # Evita publicar vídeos agendados com data futura (tolerância de 5 min de relógio)
            if idade < timedelta(minutes=-5):
                LOGGER.info("Ignorando vídeo com data futura [%s]: %s", vid, vid_info["titulo"])
                continue
        else:
            # Sem timestamp ISO (veio apenas do HTML enquanto RSS atrasa ou dá 503)
            age_hours = vid_info.get("recent_hint")
            if age_hours is None or age_hours > float(janela_maxima_horas):
                LOGGER.debug(
                    "Ignorando vídeo antigo/sem indício recente via HTML [%s] (%s).",
                    vid,
                    vid_info.get("published_text"),
                )
                continue

        eligible.append(vid_info)

    # Ordena do mais antigo para o mais recente para postar em ordem cronológica
    def sort_key(item: dict[str, Any]) -> tuple[int, float]:
        dt = item.get("published_dt")
        if dt is not None:
            return (0, dt.timestamp())
        age = item.get("recent_hint")
        return (1, -(age if age is not None else 0.0))

    eligible.sort(key=sort_key)
    return eligible


# --- Integração Discord ---


def discord_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bot {token}",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT_API,
    }


def discord_request(
    session: requests.Session,
    method: str,
    endpoint: str,
    token: str,
    *,
    acao: str,
    sleep_fn: Any = time.sleep,
    **kwargs: Any,
) -> requests.Response:
    """Chama API do Discord com retry automático em 429/5xx/rede sem vazar token em logs."""
    url = f"{DISCORD_API_BASE}{endpoint}"
    resp = http_request_with_retry(
        session,
        method,
        url,
        headers=discord_headers(token),
        label=f"Discord:{acao}",
        sleep_fn=sleep_fn,
        **kwargs,
    )
    return resp


def check_discord_response(resp: requests.Response, acao: str) -> None:
    if not resp.ok:
        raise RuntimeError(
            f"Falha na API do Discord ao {acao}: HTTP {resp.status_code} - {resp.text[:300]}"
        )


def message_contains_video_id(msg: dict[str, Any], video_id: str) -> bool:
    if video_id in (msg.get("content") or ""):
        return True
    for embed in msg.get("embeds") or []:
        if video_id in (embed.get("url") or "") or video_id in (embed.get("description") or ""):
            return True
    return False


def build_discord_payload(video: dict[str, Any]) -> dict[str, Any]:
    """Monta payload garantindo @everyone em content + allowed_mentions explícito."""
    titulo = video["titulo"]
    link = video["link"]
    if video.get("is_live"):
        cabecalho = "🔴 **ESTAMOS AO VIVO NO CANAL!** @everyone"
    else:
        cabecalho = "🚨 **VÍDEO NOVO NO CANAL!** @everyone"

    conteudo = f"{cabecalho}\n\n🎬 **{titulo}**\n\n👉 Assista agora: {link}"
    return {
        "content": conteudo,
        "allowed_mentions": {"parse": ["everyone"]},
    }


def compute_effective_permissions(
    guild_data: dict[str, Any],
    member_data: dict[str, Any],
    channel_data: dict[str, Any],
    bot_user_id: str,
) -> dict[str, bool]:
    """Calcula permissões efetivas do bot no canal alvo."""
    guild_id = guild_data["id"]
    roles = {r["id"]: r for r in guild_data.get("roles") or []}
    bot_roles = member_data.get("roles") or []

    base_perms = int(roles.get(guild_id, {}).get("permissions", 0))
    for rid in bot_roles:
        if rid in roles:
            base_perms |= int(roles[rid].get("permissions", 0))

    is_admin = bool(base_perms & PERM_ADMINISTRATOR)
    perms = base_perms

    overwrites = channel_data.get("permission_overwrites") or []
    for ow in overwrites:
        if ow.get("id") == guild_id:
            perms &= ~int(ow.get("deny", 0))
            perms |= int(ow.get("allow", 0))

    allow_roles = 0
    deny_roles = 0
    for ow in overwrites:
        if ow.get("type") == 0 and ow.get("id") in bot_roles:
            allow_roles |= int(ow.get("allow", 0))
            deny_roles |= int(ow.get("deny", 0))
    perms &= ~deny_roles
    perms |= allow_roles

    for ow in overwrites:
        if ow.get("type") == 1 and ow.get("id") == bot_user_id:
            perms &= ~int(ow.get("deny", 0))
            perms |= int(ow.get("allow", 0))

    return {
        "ADMINISTRATOR": is_admin,
        "VIEW_CHANNEL": is_admin or bool(perms & PERM_VIEW_CHANNEL),
        "SEND_MESSAGES": is_admin or bool(perms & PERM_SEND_MESSAGES),
        "MANAGE_MESSAGES": is_admin or bool(perms & PERM_MANAGE_MESSAGES),
        "READ_MESSAGE_HISTORY": is_admin or bool(perms & PERM_READ_MESSAGE_HISTORY),
        "MENTION_EVERYONE": is_admin or bool(perms & PERM_MENTION_EVERYONE),
    }


def inspect_discord_target(
    session: requests.Session,
    discord_token: str,
    discord_channel_id: str,
    *,
    sleep_fn: Any = time.sleep,
) -> dict[str, Any]:
    """Valida identidade do bot, canal alvo e permissões (incluindo @everyone)."""
    me_resp = discord_request(
        session, "GET", "/users/@me", discord_token, acao="consultar identidade", sleep_fn=sleep_fn
    )
    check_discord_response(me_resp, "consultar identidade do bot")
    me_data = me_resp.json()
    bot_user_id = me_data["id"]

    ch_resp = discord_request(
        session,
        "GET",
        f"/channels/{discord_channel_id}",
        discord_token,
        acao="consultar canal",
        sleep_fn=sleep_fn,
    )
    check_discord_response(ch_resp, "consultar canal do Discord")
    ch_data = ch_resp.json()

    perms: dict[str, bool] = {}
    guild_id = ch_data.get("guild_id")
    if guild_id:
        g_resp = discord_request(
            session, "GET", f"/guilds/{guild_id}", discord_token, acao="consultar servidor", sleep_fn=sleep_fn
        )
        m_resp = discord_request(
            session,
            "GET",
            f"/guilds/{guild_id}/members/{bot_user_id}",
            discord_token,
            acao="consultar membro bot",
            sleep_fn=sleep_fn,
        )
        if g_resp.ok and m_resp.ok:
            perms = compute_effective_permissions(g_resp.json(), m_resp.json(), ch_data, bot_user_id)

    return {
        "bot_user_id": bot_user_id,
        "bot_username": me_data.get("username", "unknown"),
        "channel_id": discord_channel_id,
        "channel_name": ch_data.get("name", "unknown"),
        "channel_type": ch_data.get("type"),
        "permissions": perms,
    }


def fetch_recent_discord_messages(
    session: requests.Session,
    discord_token: str,
    discord_channel_id: str,
    *,
    limit: int = 20,
    sleep_fn: Any = time.sleep,
) -> list[dict[str, Any]]:
    resp = discord_request(
        session,
        "GET",
        f"/channels/{discord_channel_id}/messages",
        discord_token,
        acao="listar mensagens recentes",
        params={"limit": limit},
        sleep_fn=sleep_fn,
    )
    check_discord_response(resp, "listar mensagens recentes")
    return resp.json()


def notify_discord_video(
    session: requests.Session,
    discord_token: str,
    discord_channel_id: str,
    bot_user_id: str,
    channel_type: int | None,
    video: dict[str, Any],
    *,
    do_pin: bool = True,
    do_crosspost: bool = True,
    sleep_fn: Any = time.sleep,
) -> dict[str, Any]:
    """Envia notificação no Discord com @everyone, pin opcional e crosspost opcional.

    Retorna o objeto da mensagem criada pelo Discord (HTTP 2xx garantido).
    """
    payload = build_discord_payload(video)

    # 1. Publica primeiro (garante que nunca desfixamos algo se o envio falhar)
    post_resp = discord_request(
        session,
        "POST",
        f"/channels/{discord_channel_id}/messages",
        discord_token,
        acao="enviar notificação do vídeo",
        json=payload,
        sleep_fn=sleep_fn,
    )
    check_discord_response(post_resp, "enviar notificação do vídeo")
    created_msg = post_resp.json()
    new_msg_id = created_msg["id"]
    LOGGER.info(
        "Mensagem publicada no Discord! msg_id=%s mention_everyone=%s video_id=%s",
        new_msg_id,
        created_msg.get("mention_everyone"),
        video["video_id"],
    )

    # 2. Ações pós-envio não-fatais (pin e crosspost)
    if do_pin:
        try:
            pins_resp = discord_request(
                session,
                "GET",
                f"/channels/{discord_channel_id}/pins",
                discord_token,
                acao="listar pins",
                sleep_fn=sleep_fn,
            )
            if pins_resp.ok:
                for pinned in pins_resp.json():
                    if (pinned.get("author") or {}).get("id") == bot_user_id:
                        pin_id = pinned["id"]
                        if pin_id == new_msg_id:
                            continue
                        del_resp = discord_request(
                            session,
                            "DELETE",
                            f"/channels/{discord_channel_id}/pins/{pin_id}",
                            discord_token,
                            acao="desfixar pin anterior",
                            sleep_fn=sleep_fn,
                        )
                        if del_resp.ok:
                            LOGGER.info("Mensagem anterior desfixada: %s", pin_id)
                        else:
                            LOGGER.warning("Não foi possível desfixar %s (HTTP %d).", pin_id, del_resp.status_code)
            pin_resp = discord_request(
                session,
                "PUT",
                f"/channels/{discord_channel_id}/pins/{new_msg_id}",
                discord_token,
                acao="fixar nova mensagem",
                sleep_fn=sleep_fn,
            )
            if pin_resp.ok:
                LOGGER.info("Nova mensagem fixada: %s", new_msg_id)
            else:
                LOGGER.warning("Não foi possível fixar mensagem %s (HTTP %d).", new_msg_id, pin_resp.status_code)
        except Exception as exc:
            LOGGER.warning("Aviso não-fatal ao atualizar pin da mensagem %s: %s", new_msg_id, exc)

    if do_crosspost and channel_type == 5:
        try:
            cross_resp = discord_request(
                session,
                "POST",
                f"/channels/{discord_channel_id}/messages/{new_msg_id}/crosspost",
                discord_token,
                acao="crosspost anúncio",
                sleep_fn=sleep_fn,
            )
            if cross_resp.ok:
                LOGGER.info("Crosspost publicado no canal de anúncios: %s", new_msg_id)
            else:
                LOGGER.warning(
                    "Falha não-fatal no crosspost da mensagem %s (HTTP %d).",
                    new_msg_id,
                    cross_resp.status_code,
                )
        except Exception as exc:
            LOGGER.warning("Aviso não-fatal ao tentar crosspost: %s", exc)

    return created_msg


# --- Ciclo principal de verificação ---


def run_check_cycle(
    session: requests.Session,
    *,
    discord_token: str,
    youtube_channel_id: str,
    discord_channel_id: str,
    state_path: Path,
    ignorar_shorts: bool,
    janela_maxima_horas: int,
    state_max_ids: int,
    youtube_api_key: str = "",
    dry_run: bool = False,
    do_pin: bool = True,
    do_crosspost: bool = True,
    discord_meta_cache: dict[str, Any] | None = None,
    sleep_fn: Any = time.sleep,
) -> dict[str, Any]:
    """Executa um ciclo completo de verificação sem derrubar o daemon em erros transitórios."""
    candidates, sources_ok = collect_channel_videos(
        session,
        youtube_channel_id,
        ignorar_shorts=ignorar_shorts,
        youtube_api_key=youtube_api_key,
        sleep_fn=sleep_fn,
    )

    if sources_ok == 0:
        LOGGER.error("Todas as fontes do YouTube falharam neste ciclo. Tentando novamente no próximo ciclo.")
        return {"status": "youtube_unavailable", "notified": []}

    if not candidates:
        LOGGER.info("Nenhum vídeo retornado pelo canal %s.", youtube_channel_id)
        return {"status": "empty", "notified": []}

    state = load_state(state_path)

    # Primeira execução: inicializa state.json sem floodar o Discord com vídeos antigos
    if state is None:
        seed_ids = [c["video_id"] for c in reversed(candidates)]
        if dry_run:
            LOGGER.info(
                "[DRY-RUN] state.json ainda não existe. Inicializaria com %d vídeo(s) existentes (mais recente: %s).",
                len(seed_ids),
                candidates[0]["video_id"],
            )
            return {"status": "dry_run_would_seed", "notified": []}

        save_state_atomic(state_path, seed_ids, max_ids=state_max_ids)
        LOGGER.info(
            "Primeira execução: %s inicializado com %d vídeo(s) já existentes no canal (mais recente: %s — %s). Nenhum vídeo antigo foi disparado.",
            state_path,
            len(seed_ids),
            candidates[0]["video_id"],
            candidates[0]["titulo"],
        )
        return {"status": "seeded", "notified": []}

    notified_list: list[str] = list(state["notified_ids"])
    notified_set = set(notified_list)

    new_videos = filter_new_eligible_videos(
        candidates,
        notified_set,
        ignorar_shorts=ignorar_shorts,
        janela_maxima_horas=janela_maxima_horas,
    )

    if not new_videos:
        latest = candidates[0]
        LOGGER.info(
            "Checagem concluída (%d fonte(s) OK, %d vídeo(s) vistos). Nenhum vídeo novo (último: %s).",
            sources_ok,
            len(candidates),
            latest["video_id"],
        )
        return {"status": "no_new_videos", "notified": []}

    LOGGER.info("%d vídeo(s) novo(s) detectado(s)!", len(new_videos))

    # Valida/recupera metadados do canal no Discord (com cache em memória no modo loop)
    if discord_meta_cache is None or not discord_meta_cache:
        meta = inspect_discord_target(session, discord_token, discord_channel_id, sleep_fn=sleep_fn)
        if discord_meta_cache is not None:
            discord_meta_cache.update(meta)
    else:
        meta = discord_meta_cache

    perms = meta.get("permissions") or {}
    if perms and not perms.get("MENTION_EVERYONE", True):
        LOGGER.error(
            "ALERTA: o bot %s NÃO tem permissão MENTION_EVERYONE no canal #%s (%s)!",
            meta.get("bot_username"),
            meta.get("channel_name"),
            discord_channel_id,
        )

    # Guarda secundária: checa últimas 20 mensagens do Discord (evita duplicar post manual)
    recent_msgs = fetch_recent_discord_messages(
        session, discord_token, discord_channel_id, limit=20, sleep_fn=sleep_fn
    )

    sent_results: list[dict[str, Any]] = []
    for video in new_videos:
        vid = video["video_id"]
        already_in_channel = any(message_contains_video_id(m, vid) for m in recent_msgs)
        if already_in_channel:
            LOGGER.info(
                "Vídeo [%s] (%s) já consta nas últimas mensagens do Discord. Registrando em state.json sem duplicar.",
                vid,
                video["titulo"],
            )
            if not dry_run:
                notified_list.append(vid)
                save_state_atomic(state_path, notified_list, max_ids=state_max_ids)
            continue

        if dry_run:
            payload = build_discord_payload(video)
            LOGGER.info(
                "[DRY-RUN] Enviaria para #%s (%s) | payload=%s",
                meta.get("channel_name"),
                discord_channel_id,
                json.dumps(payload, ensure_ascii=False),
            )
            sent_results.append({"video_id": vid, "dry_run": True, "payload": payload})
            continue

        # Envia no Discord e SÓ persiste em state.json após HTTP 2xx confirmado
        created_msg = notify_discord_video(
            session,
            discord_token,
            discord_channel_id,
            meta["bot_user_id"],
            meta.get("channel_type"),
            video,
            do_pin=do_pin,
            do_crosspost=do_crosspost,
            sleep_fn=sleep_fn,
        )
        notified_list.append(vid)
        save_state_atomic(state_path, notified_list, max_ids=state_max_ids)
        LOGGER.info("Estado atualizado atomicamente em %s com video_id=%s.", state_path, vid)
        sent_results.append(
            {
                "video_id": vid,
                "message_id": created_msg["id"],
                "mention_everyone": created_msg.get("mention_everyone"),
            }
        )

    return {"status": "notified", "notified": sent_results}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="DFD Security — YouTube Notifier para Discord")
    parser.add_argument("--loop", action="store_true", help="Executa continuamente 24/7 com intervalo configurável.")
    parser.add_argument("--once", action="store_true", help="Executa apenas 1 ciclo de verificação (padrão).")
    parser.add_argument("--dry-run", action="store_true", help="Simula detecção e payload sem enviar ao Discord nem alterar state.json.")
    parser.add_argument("--check-config", action="store_true", help="Valida YouTube, canal do Discord e permissão de @everyone.")
    parser.add_argument("--no-pin", action="store_true", help="Não altera mensagens fixadas ao enviar.")
    parser.add_argument("--no-crosspost", action="store_true", help="Não faz crosspost em canais de anúncio.")
    parser.add_argument("--state-file", type=str, default=None, help="Caminho alternativo para state.json.")
    parser.add_argument("--interval", type=int, default=None, help="Intervalo em segundos no modo --loop.")
    parser.add_argument("--verbose", action="store_true", help="Ativa logs detalhados (DEBUG).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    log_file_env = (os.getenv("LOG_FILE") or "").strip()
    log_path = Path(log_file_env) if log_file_env else (BASE_DIR / "logs" / "youtube-notifier.log")
    if not log_path.is_absolute():
        log_path = BASE_DIR / log_path
    setup_logging(log_path, verbose=args.verbose)

    discord_token = get_required_env("DISCORD_TOKEN")
    youtube_channel_id = get_required_env("YOUTUBE_CHANNEL_ID")
    discord_channel_id = get_required_env("DISCORD_CHANNEL_ID")
    youtube_api_key = (os.getenv("YOUTUBE_API_KEY") or "").strip()

    ignorar_shorts = env_bool("IGNORAR_SHORTS", False)
    janela_maxima_horas = env_int("JANELA_MAXIMA_HORAS", 24, minimum=1)
    state_max_ids = env_int("STATE_MAX_IDS", 100, minimum=50)
    interval_seconds = args.interval or env_int("CHECK_INTERVAL_SECONDS", 60, minimum=15)

    state_file_raw = args.state_file or (os.getenv("STATE_FILE") or "").strip() or "state.json"
    state_path = Path(state_file_raw)
    if not state_path.is_absolute():
        state_path = BASE_DIR / state_path

    session = requests.Session()

    if args.check_config:
        LOGGER.info("Validando configuração (YouTube + Discord)...")
        meta = inspect_discord_target(session, discord_token, discord_channel_id)
        LOGGER.info(
            "Discord OK: bot=%s (%s) | canal=#%s (%s, type=%s) | perms=%s",
            meta["bot_username"],
            meta["bot_user_id"],
            meta["channel_name"],
            meta["channel_id"],
            meta["channel_type"],
            meta["permissions"],
        )
        candidates, sources_ok = collect_channel_videos(
            session, youtube_channel_id, ignorar_shorts=ignorar_shorts, youtube_api_key=youtube_api_key
        )
        if sources_ok == 0 or not candidates:
            LOGGER.error("Falha ao consultar vídeos do YouTube para o canal %s.", youtube_channel_id)
            return 1
        top = candidates[0]
        LOGGER.info(
            "YouTube OK (%d fonte(s), %d vídeos): mais recente=[%s] %s (%s) | %s",
            sources_ok,
            len(candidates),
            top["video_id"],
            top["titulo"],
            top["published_text"],
            top["link"],
        )
        if meta["permissions"] and not meta["permissions"].get("MENTION_EVERYONE", False):
            LOGGER.error("Bot sem permissão MENTION_EVERYONE no canal alvo!")
            return 1
        return 0

    # Lock exclusivo (ignorado apenas em dry-run ou quando usando --state-file de teste)
    lock: ExclusiveLock | None = None
    if not args.dry_run and not args.state_file:
        lock = ExclusiveLock(BASE_DIR / "notifier.lock")
        if not lock.acquire():
            LOGGER.warning("Outra instância já está em execução (lock ativo em notifier.lock). Saindo.")
            return 0

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    discord_meta_cache: dict[str, Any] = {}

    try:
        if args.loop:
            LOGGER.info(
                "Iniciando DFD YouTube Notifier em modo daemon 24/7 (intervalo=%ds, state=%s, ignorar_shorts=%s).",
                interval_seconds,
                state_path,
                ignorar_shorts,
            )
            try:
                meta = inspect_discord_target(session, discord_token, discord_channel_id)
                discord_meta_cache.update(meta)
                LOGGER.info(
                    "Canal Discord validado: #%s (id=%s, type=%s) | bot=%s | MENTION_EVERYONE=%s",
                    meta["channel_name"],
                    meta["channel_id"],
                    meta["channel_type"],
                    meta["bot_username"],
                    (meta.get("permissions") or {}).get("MENTION_EVERYONE"),
                )
            except Exception as exc:
                LOGGER.warning("Não foi possível validar canal Discord na inicialização (tentará no ciclo): %s", exc)

            while not _STOP_REQUESTED:
                started = time.monotonic()
                try:
                    run_check_cycle(
                        session,
                        discord_token=discord_token,
                        youtube_channel_id=youtube_channel_id,
                        discord_channel_id=discord_channel_id,
                        state_path=state_path,
                        ignorar_shorts=ignorar_shorts,
                        janela_maxima_horas=janela_maxima_horas,
                        state_max_ids=state_max_ids,
                        youtube_api_key=youtube_api_key,
                        dry_run=args.dry_run,
                        do_pin=not args.no_pin,
                        do_crosspost=not args.no_crosspost,
                        discord_meta_cache=discord_meta_cache,
                    )
                except Exception as exc:
                    LOGGER.exception("Erro transitório no ciclo (daemon continua ativo): %s", exc)

                elapsed = time.monotonic() - started
                remaining = max(1.0, interval_seconds - elapsed)
                # Dorme em fatias de 1s para responder rápido a SIGTERM/SIGINT
                end_sleep = time.monotonic() + remaining
                while not _STOP_REQUESTED and time.monotonic() < end_sleep:
                    time.sleep(min(1.0, end_sleep - time.monotonic()))

            LOGGER.info("Daemon encerrado com sucesso.")
            return 0

        # Execução única (--once ou padrão)
        try:
            run_check_cycle(
                session,
                discord_token=discord_token,
                youtube_channel_id=youtube_channel_id,
                discord_channel_id=discord_channel_id,
                state_path=state_path,
                ignorar_shorts=ignorar_shorts,
                janela_maxima_horas=janela_maxima_horas,
                state_max_ids=state_max_ids,
                youtube_api_key=youtube_api_key,
                dry_run=args.dry_run,
                do_pin=not args.no_pin,
                do_crosspost=not args.no_crosspost,
                discord_meta_cache=discord_meta_cache,
            )
            return 0
        except Exception as exc:
            LOGGER.exception("Erro no ciclo de verificação: %s", exc)
            return 1
    finally:
        session.close()
        if lock is not None:
            lock.release()


if __name__ == "__main__":
    sys.exit(main())
