#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 DFD (dfdx047)
"""Testes automatizados de resiliência, estado atômico e payload Discord."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

import notificar_youtube as ny


def _fake_response(
    status_code: int,
    *,
    text: str = "",
    content: bytes | None = None,
    json_data: dict | list | None = None,
    headers: dict[str, str] | None = None,
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.headers.update(headers or {})
    if json_data is not None:
        resp._content = json.dumps(json_data).encode("utf-8")
        resp.headers.setdefault("Content-Type", "application/json")
    elif content is not None:
        resp._content = content
    else:
        resp._content = text.encode("utf-8")
    resp.url = "https://example.test"
    return resp


def _sample_rss(entries: list[tuple[str, str, str, str]]) -> bytes:
    """Gera XML Atom válido do YouTube RSS: (video_id, title, link, published_iso)."""
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<feed xmlns:yt="http://www.youtube.com/xml/schemas/2015" xmlns="http://www.w3.org/2005/Atom">',
    ]
    for vid, title, link, pub in entries:
        parts.append(
            f"<entry>"
            f"<yt:videoId>{vid}</yt:videoId>"
            f"<title>{title}</title>"
            f'<link rel="alternate" href="{link}"/>'
            f"<published>{pub}</published>"
            f"</entry>"
        )
    parts.append("</feed>")
    return "".join(parts).encode("utf-8")


class TestResilienceAndState(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.state_path = Path(self.tmp.name) / "state.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_http_503_retries_and_recovers(self) -> None:
        """Simula 2x HTTP 503 seguidos de HTTP 200 e comprova retry com backoff."""
        session = MagicMock(spec=requests.Session)
        now_iso = datetime.now(timezone.utc).isoformat()
        rss_ok = _sample_rss([("vid_503_ok", "Vídeo após 503", "https://www.youtube.com/watch?v=vid_503_ok", now_iso)])
        session.request.side_effect = [
            _fake_response(503, text="Service Unavailable"),
            _fake_response(503, text="Service Unavailable"),
            _fake_response(200, content=rss_ok),
        ]
        sleeps: list[float] = []
        videos = ny.fetch_videos_from_rss(session, "UCtest", sleep_fn=sleeps.append)

        self.assertEqual(len(videos), 1)
        self.assertEqual(videos[0]["video_id"], "vid_503_ok")
        self.assertEqual(session.request.call_count, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertGreater(sleeps[1], sleeps[0] - 0.6)  # backoff crescente

    def test_discord_429_respects_retry_after_and_succeeds(self) -> None:
        """Simula Discord HTTP 429 com retry_after e comprova retry respeitando o tempo."""
        session = MagicMock(spec=requests.Session)
        session.request.side_effect = [
            _fake_response(429, json_data={"message": "You are being rate limited.", "retry_after": 1.5}),
            _fake_response(200, json_data={"id": "999001", "mention_everyone": True}),
        ]
        sleeps: list[float] = []
        video = {
            "video_id": "abc123",
            "titulo": "Teste Rate Limit",
            "link": "https://www.youtube.com/watch?v=abc123",
            "is_live": False,
        }
        created = ny.notify_discord_video(
            session,
            "fake_token",
            "12345",
            "bot_id",
            5,
            video,
            do_pin=False,
            do_crosspost=False,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(created["id"], "999001")
        self.assertTrue(created["mention_everyone"])
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 1.5)

        # Valida payload enviado: @everyone em content + allowed_mentions explícito
        call_kwargs = session.request.call_args_list[0].kwargs
        payload = call_kwargs["json"]
        self.assertIn("@everyone", payload["content"])
        self.assertEqual(payload["allowed_mentions"], {"parse": ["everyone"]})

    def test_network_drop_never_marks_video_as_notified(self) -> None:
        """Simula queda total do Discord (503 / ConnectionError) e comprova que state.json NÃO salva o vídeo."""
        ny.save_state_atomic(self.state_path, ["old_video_1"], max_ids=50)
        now = datetime.now(timezone.utc)
        new_video = {
            "video_id": "brand_new_vid",
            "titulo": "Vídeo Novo Durante Falha Discord",
            "link": "https://www.youtube.com/watch?v=brand_new_vid",
            "published_dt": now - timedelta(minutes=2),
            "published_text": "agora",
            "is_short": False,
            "is_live": False,
            "is_upcoming": False,
            "source": "rss",
            "recent_hint": 0.03,
        }

        session = MagicMock(spec=requests.Session)
        # GET /messages -> vazio; POST /messages -> 3x ConnectionError
        session.request.side_effect = [
            _fake_response(200, json_data=[]),
            requests.ConnectionError("DNS/network down"),
            requests.ConnectionError("DNS/network down"),
            requests.ConnectionError("DNS/network down"),
        ]

        with patch.object(ny, "collect_channel_videos", return_value=([new_video], 2)):
            with self.assertRaises(requests.ConnectionError):
                ny.run_check_cycle(
                    session,
                    discord_token="tok",
                    youtube_channel_id="UCtest",
                    discord_channel_id="12345",
                    state_path=self.state_path,
                    ignorar_shorts=False,
                    janela_maxima_horas=24,
                    state_max_ids=50,
                    discord_meta_cache={
                        "bot_user_id": "bot1",
                        "bot_username": "DFD Security",
                        "channel_name": "vídeo-novo",
                        "channel_type": 5,
                        "permissions": {"MENTION_EVERYONE": True},
                    },
                    sleep_fn=lambda _s: None,
                )

        # state.json NÃO pode conter brand_new_vid!
        state_after = ny.load_state(self.state_path)
        self.assertIsNotNone(state_after)
        self.assertEqual(state_after["notified_ids"], ["old_video_1"])
        self.assertNotIn("brand_new_vid", state_after["notified_ids"])

    def test_first_run_seeds_without_flooding_discord(self) -> None:
        """Na primeira execução sem state.json, inicializa o estado sem disparar mensagens antigas."""
        now = datetime.now(timezone.utc)
        existing = [
            {
                "video_id": f"v{i}",
                "titulo": f"Vídeo {i}",
                "link": f"https://www.youtube.com/watch?v=v{i}",
                "published_dt": now - timedelta(hours=i + 1),
                "published_text": "",
                "is_short": False,
                "is_live": False,
                "is_upcoming": False,
                "source": "rss",
                "recent_hint": None,
            }
            for i in range(5)
        ]
        session = MagicMock(spec=requests.Session)
        with patch.object(ny, "collect_channel_videos", return_value=(existing, 2)):
            res = ny.run_check_cycle(
                session,
                discord_token="tok",
                youtube_channel_id="UCtest",
                discord_channel_id="12345",
                state_path=self.state_path,
                ignorar_shorts=False,
                janela_maxima_horas=24,
                state_max_ids=50,
                sleep_fn=lambda _s: None,
            )

        self.assertEqual(res["status"], "seeded")
        session.request.assert_not_called()  # Zero chamadas ao Discord!
        saved = ny.load_state(self.state_path)
        self.assertEqual(set(saved["notified_ids"]), {"v0", "v1", "v2", "v3", "v4"})

    def test_rss_503_falls_back_to_html_without_crashing(self) -> None:
        """Se o RSS cair em 503, o coletor usa a página /videos sem falhar o ciclo."""
        html_video = {
            "video_id": "fast_html_vid",
            "titulo": "Vídeo Recente Via HTML",
            "link": "https://www.youtube.com/watch?v=fast_html_vid",
            "published_dt": None,
            "published_text": "há 2 minutos",
            "is_short": False,
            "is_live": False,
            "is_upcoming": False,
            "source": "html_videos",
            "recent_hint": 2 / 60.0,
        }
        session = MagicMock(spec=requests.Session)
        with (
            patch.object(ny, "fetch_videos_from_rss", side_effect=RuntimeError("YouTube RSS retornou HTTP 503")),
            patch.object(
                ny,
                "fetch_videos_from_channel_tab",
                side_effect=lambda _s, _c, tab, **_kw: [html_video] if tab == "videos" else [],
            ),
        ):
            videos, sources_ok = ny.collect_channel_videos(session, "UCtest", sleep_fn=lambda _s: None)

        self.assertGreaterEqual(sources_ok, 1)
        self.assertEqual([v["video_id"] for v in videos], ["fast_html_vid"])
        eligible = ny.filter_new_eligible_videos(
            videos, {"older_vid"}, ignorar_shorts=False, janela_maxima_horas=24
        )
        self.assertEqual([v["video_id"] for v in eligible], ["fast_html_vid"])

    def test_multiple_simultaneous_videos_and_upcoming_filter(self) -> None:
        """Dois vídeos novos simultâneos são ambos notificados em ordem cronológica; estreias agendadas são ignoradas."""
        now = datetime.now(timezone.utc)
        candidates = [
            {
                "video_id": "upcoming_premiere",
                "titulo": "Estreia Amanhã",
                "link": "https://www.youtube.com/watch?v=upcoming_premiere",
                "published_dt": None,
                "published_text": "Estreia em 03/01",
                "is_short": False,
                "is_live": False,
                "is_upcoming": True,
                "source": "html_videos",
                "recent_hint": None,
            },
            {
                "video_id": "new_second",
                "titulo": "Segundo Vídeo Novo",
                "link": "https://www.youtube.com/watch?v=new_second",
                "published_dt": now - timedelta(minutes=1),
                "published_text": "",
                "is_short": False,
                "is_live": False,
                "is_upcoming": False,
                "source": "rss",
                "recent_hint": None,
            },
            {
                "video_id": "new_first",
                "titulo": "Primeiro Vídeo Novo",
                "link": "https://www.youtube.com/watch?v=new_first",
                "published_dt": now - timedelta(minutes=5),
                "published_text": "",
                "is_short": False,
                "is_live": False,
                "is_upcoming": False,
                "source": "rss",
                "recent_hint": None,
            },
            {
                "video_id": "resurfaced_old",
                "titulo": "Vídeo Antigo Ressurgido",
                "link": "https://www.youtube.com/watch?v=resurfaced_old",
                "published_dt": None,
                "published_text": "há 3 semanas",
                "is_short": False,
                "is_live": False,
                "is_upcoming": False,
                "source": "html_videos",
                "recent_hint": 24.0 * 21,
            },
        ]
        eligible = ny.filter_new_eligible_videos(
            candidates, set(), ignorar_shorts=False, janela_maxima_horas=24, now_utc=now
        )
        self.assertEqual([v["video_id"] for v in eligible], ["new_first", "new_second"])

    def test_atomic_state_cap_and_no_tmp_leftover(self) -> None:
        """Gravação atômica limita ao máximo configurado e não deixa arquivos .tmp."""
        ids = [f"vid_{i}" for i in range(120)]
        ny.save_state_atomic(self.state_path, ids, max_ids=50)
        loaded = ny.load_state(self.state_path)
        self.assertEqual(len(loaded["notified_ids"]), 50)
        self.assertEqual(loaded["notified_ids"][0], "vid_70")
        self.assertEqual(loaded["notified_ids"][-1], "vid_119")
        leftovers = list(self.state_path.parent.glob("*.tmp*"))
        self.assertEqual(leftovers, [])

    def test_parse_relative_age_ptbr_and_en(self) -> None:
        age, live, upcoming = ny.parse_relative_age_hours(["3,3 mil", "há 5 minutos"])
        self.assertAlmostEqual(age, 5 / 60.0, places=3)
        self.assertFalse(live)
        self.assertFalse(upcoming)

        age2, live2, upcoming2 = ny.parse_relative_age_hours(["52 mil", "há 5 dias"])
        self.assertEqual(age2, 120.0)
        self.assertFalse(live2)
        self.assertFalse(upcoming2)

        age3, live3, upcoming3 = ny.parse_relative_age_hours(["AO VIVO", "420 assistindo"])
        self.assertEqual(age3, 0.0)
        self.assertTrue(live3)
        self.assertFalse(upcoming3)

        _age4, live4, upcoming4 = ny.parse_relative_age_hours(["Estreia em 05/01/2027"])
        self.assertFalse(live4)
        self.assertTrue(upcoming4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
