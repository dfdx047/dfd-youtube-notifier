# SPDX-License-Identifier: MIT
# Copyright (c) 2026 DFD (dfdx047)

import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import requests

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    # Em produção (GitHub Actions), as variáveis vêm dos Secrets do ambiente.
    pass

# Flag opcional: mude para True se quiser ignorar YouTube Shorts ("/shorts/" na URL)
IGNORAR_SHORTS = False

# Janela máxima para considerar um vídeo como "novo" (evita repostar vídeos antigos)
JANELA_MAXIMA_HORAS = 24

DISCORD_API_BASE = "https://discord.com/api/v10"
YOUTUBE_RSS_URL = "https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}"
REQUEST_TIMEOUT = 15

ATOM_NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "yt": "http://www.youtube.com/xml/schemas/2015",
}


def get_required_env(name: str) -> str:
    value = (os.getenv(name) or "").strip()
    if not value:
        raise SystemExit(f"Erro: variável de ambiente obrigatória '{name}' não configurada.")
    return value


def fetch_latest_video(youtube_channel_id: str) -> dict | None:
    url = YOUTUBE_RSS_URL.format(channel_id=youtube_channel_id)
    resp = requests.get(
        url,
        headers={"User-Agent": "DFD-Security-YouTubeNotifier/1.0"},
        timeout=REQUEST_TIMEOUT,
    )
    resp.raise_for_status()

    root = ET.fromstring(resp.content)
    entries = root.findall("atom:entry", ATOM_NS)
    if not entries:
        print("Nenhum vídeo encontrado no feed RSS do canal.")
        return None

    now_utc = datetime.now(timezone.utc)
    limite = timedelta(hours=JANELA_MAXIMA_HORAS)

    for entry in entries:
        video_id_el = entry.find("yt:videoId", ATOM_NS)
        title_el = entry.find("atom:title", ATOM_NS)
        published_el = entry.find("atom:published", ATOM_NS)
        link_el = entry.find("atom:link[@rel='alternate']", ATOM_NS)

        if video_id_el is None or not video_id_el.text:
            continue

        video_id = video_id_el.text.strip()
        titulo = (title_el.text or "Sem título").strip() if title_el is not None else "Sem título"
        link = (
            link_el.attrib.get("href", "").strip()
            if link_el is not None
            else f"https://www.youtube.com/watch?v={video_id}"
        )
        if not link:
            link = f"https://www.youtube.com/watch?v={video_id}"

        if IGNORAR_SHORTS and "/shorts/" in link.lower():
            print(f"Ignorando Short ({video_id}): {titulo}")
            continue

        if published_el is None or not published_el.text:
            continue

        published_raw = published_el.text.strip()
        published_dt = datetime.fromisoformat(published_raw.replace("Z", "+00:00"))
        if published_dt.tzinfo is None:
            published_dt = published_dt.replace(tzinfo=timezone.utc)

        idade = now_utc - published_dt
        if idade > limite:
            print(
                f"Vídeo mais recente ({video_id}) tem mais de {JANELA_MAXIMA_HORAS}h "
                f"(publicado em {published_dt.strftime('%Y-%m-%d %H:%M UTC')}). Nada a fazer."
            )
            return None

        return {
            "video_id": video_id,
            "titulo": titulo,
            "link": link,
            "published_at": published_dt.strftime("%Y-%m-%d %H:%M UTC"),
        }

    print("Nenhum vídeo elegível encontrado no feed RSS.")
    return None


def discord_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bot {token}",
        "Content-Type": "application/json",
        "User-Agent": "DFD-Security-YouTubeNotifier/1.0",
    }


def check_discord_response(resp: requests.Response, acao: str) -> None:
    if not resp.ok:
        # Nunca inclui cabeçalhos ou token no log de erro
        raise RuntimeError(
            f"Falha na API do Discord ao {acao}: HTTP {resp.status_code} - {resp.text[:300]}"
        )


def message_contains_video_id(msg: dict, video_id: str) -> bool:
    if video_id in (msg.get("content") or ""):
        return True
    for embed in msg.get("embeds") or []:
        if video_id in (embed.get("url") or "") or video_id in (embed.get("description") or ""):
            return True
    return False


def main() -> int:
    discord_token = get_required_env("DISCORD_TOKEN")
    youtube_channel_id = get_required_env("YOUTUBE_CHANNEL_ID")
    discord_channel_id = get_required_env("DISCORD_CHANNEL_ID")

    video = fetch_latest_video(youtube_channel_id)
    if not video:
        return 0

    video_id = video["video_id"]
    titulo = video["titulo"]
    link = video["link"]
    print(f"Vídeo recente detectado: [{video_id}] {titulo} ({video['published_at']})")

    headers = discord_headers(discord_token)

    # Identifica o ID do próprio bot (para desfixar apenas pins feitos por ele)
    me_resp = requests.get(f"{DISCORD_API_BASE}/users/@me", headers=headers, timeout=REQUEST_TIMEOUT)
    check_discord_response(me_resp, "consultar identidade do bot")
    bot_user_id = me_resp.json()["id"]

    # Consulta metadados do canal (para saber se é canal de anúncio, type == 5)
    ch_resp = requests.get(
        f"{DISCORD_API_BASE}/channels/{discord_channel_id}",
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    check_discord_response(ch_resp, "consultar canal do Discord")
    channel_type = ch_resp.json().get("type")

    # a) Busca últimas 20 mensagens para evitar duplicidade
    msgs_resp = requests.get(
        f"{DISCORD_API_BASE}/channels/{discord_channel_id}/messages",
        headers=headers,
        params={"limit": 20},
        timeout=REQUEST_TIMEOUT,
    )
    check_discord_response(msgs_resp, "listar mensagens recentes")
    for msg in msgs_resp.json():
        if message_contains_video_id(msg, video_id):
            print(f"Vídeo {video_id} já foi publicado anteriormente (msg ID {msg['id']}). Encerrando.")
            return 0

    # b) Busca mensagens fixadas e desfixa as que foram enviadas pelo próprio bot
    pins_resp = requests.get(
        f"{DISCORD_API_BASE}/channels/{discord_channel_id}/pins",
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    check_discord_response(pins_resp, "listar mensagens fixadas")
    for pinned in pins_resp.json():
        author_id = (pinned.get("author") or {}).get("id")
        if author_id == bot_user_id:
            pin_id = pinned["id"]
            del_resp = requests.delete(
                f"{DISCORD_API_BASE}/channels/{discord_channel_id}/pins/{pin_id}",
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )
            if del_resp.ok:
                print(f"Mensagem anterior desfixada: {pin_id}")
            else:
                print(
                    f"Aviso: não foi possível desfixar mensagem {pin_id} "
                    f"(HTTP {del_resp.status_code})."
                )

    # c) Publica a nova mensagem marcando @everyone
    conteudo = (
        f"🚨 **VÍDEO NOVO NO CANAL!** @everyone\n\n"
        f"🎬 **{titulo}**\n\n"
        f"👉 Assista agora: {link}"
    )
    post_resp = requests.post(
        f"{DISCORD_API_BASE}/channels/{discord_channel_id}/messages",
        headers=headers,
        json={
            "content": conteudo,
            "allowed_mentions": {"parse": ["everyone"]},
        },
        timeout=REQUEST_TIMEOUT,
    )
    check_discord_response(post_resp, "enviar notificação do vídeo")
    new_msg_id = post_resp.json()["id"]
    print(f"Mensagem publicada com sucesso! ID: {new_msg_id}")

    # d) Fixa a nova mensagem
    pin_resp = requests.put(
        f"{DISCORD_API_BASE}/channels/{discord_channel_id}/pins/{new_msg_id}",
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    check_discord_response(pin_resp, "fixar nova mensagem")
    print(f"Nova mensagem fixada: {new_msg_id}")

    # e) Se o canal for de anúncio (type == 5), publica (crosspost)
    if channel_type == 5:
        try:
            cross_resp = requests.post(
                f"{DISCORD_API_BASE}/channels/{discord_channel_id}/messages/{new_msg_id}/crosspost",
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )
            if cross_resp.ok:
                print(f"Mensagem publicada (crosspost) no canal de anúncio: {new_msg_id}")
            else:
                print(
                    f"Aviso: falha ao fazer crosspost da mensagem {new_msg_id} "
                    f"(HTTP {cross_resp.status_code})."
                )
        except requests.RequestException as exc:
            print(f"Aviso: erro de rede ao tentar crosspost: {exc.__class__.__name__}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
