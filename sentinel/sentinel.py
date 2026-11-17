"""
==========================================================
  SENTINEL RESEAU - Systeme de Detection d'Intrusions (IDS)
  Point d'entree principal (Main)
==========================================================
"""

import json
import logging
import os
import queue
import sys
import threading
import time
from datetime import datetime, timezone

from analyzer import AnalyseurLigne
from ban_manager import GestionnaireBannissement
from ollama_client import ClientOllama

_EXTRA_FIELDS = (
    "event",
    "ip",
    "uri",
    "verdict",
    "latency_ms",
    "reason",
    "total_lines",
    "total_threats",
)


class JsonFormatter(logging.Formatter):
    """Formate les logs applicatifs en JSON structuré (une entrée par ligne)."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in _EXTRA_FIELDS:
            value = getattr(record, field, None)
            if value is not None:
                payload[field] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def _configure_logging() -> None:
    handler = logging.StreamHandler()
    if os.getenv("LOG_FORMAT", "json").lower() == "text":
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s - %(message)s", "%Y-%m-%d %H:%M:%S")
        )
    else:
        handler.setFormatter(JsonFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)


_configure_logging()
logger = logging.getLogger("Sentinel")


def _parse_queue_size() -> int:
    raw = os.getenv("ANALYSIS_QUEUE_SIZE", "256")
    try:
        val = int(raw)
        return val if val > 0 else 256
    except ValueError:
        return 256


class Sentinel:
    def __init__(self, queue_maxsize: int | None = None):
        self._analyseur = AnalyseurLigne()
        self._client_ia = ClientOllama()
        self._bannissement = GestionnaireBannissement()
        self._fichier_log = os.getenv("LOG_FILE", "/logs/access.log")
        self._total_lignes = 0
        self._total_suspectes = 0
        self._total_menaces = 0
        self._stats_lock = threading.Lock()
        self._stop_event = threading.Event()
        maxsize = queue_maxsize if queue_maxsize is not None else _parse_queue_size()
        self._analysis_queue: queue.Queue[tuple[str, str, str]] = queue.Queue(maxsize=maxsize)

        logger.info("SENTINEL RESEAU -- Demarrage du systeme IDS", extra={"event": "startup"})

    def _analyser_et_agir(self, ip: str, uri: str, ligne: str) -> None:
        if self._bannissement.est_bannie(ip):
            return

        logger.info(
            f"[IA] Analyse IP {ip} : {uri}",
            extra={"event": "suspicious_request", "ip": ip, "uri": uri},
        )
        verdict = self._client_ia.analyser(ligne)

        if verdict == "MENACE":
            with self._stats_lock:
                self._total_menaces += 1
            self._bannissement.ban_ip(ip, f"Attaque confirmée: {uri}")
        elif verdict == "SAFE":
            logger.info(
                f"[SAFE] Faux positif pour {ip}",
                extra={"event": "false_positive", "ip": ip, "uri": uri, "verdict": "SAFE"},
            )
        elif verdict == "INDETERMINE":
            logger.warning(
                f"[INDETERMINE] Verdict ambigu pour {ip}, aucun bannissement automatique",
                extra={"event": "ambiguous_verdict", "ip": ip, "uri": uri, "verdict": "INDETERMINE"},
            )

    def _worker_analyse(self) -> None:
        while not self._stop_event.is_set() or not self._analysis_queue.empty():
            try:
                ip, uri, ligne = self._analysis_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._analyser_et_agir(ip, uri, ligne)
            except Exception as exc:
                logger.error(f"Erreur dans le worker d'analyse : {exc}")
            finally:
                self._analysis_queue.task_done()

    def _traiter_ligne(self, ligne: str, sync: bool = False):
        ligne = ligne.strip()
        if not ligne:
            return
        with self._stats_lock:
            self._total_lignes += 1

        if not self._analyseur.est_suspecte(ligne):
            return
        with self._stats_lock:
            self._total_suspectes += 1

        infos = self._analyseur.parser_ligne(ligne)
        if not infos:
            return
        ip = infos["ip"]

        if self._bannissement.est_bannie(ip):
            return

        if sync:
            self._analyser_et_agir(ip, infos["uri"], ligne)
            return

        try:
            self._analysis_queue.put_nowait((ip, infos["uri"], ligne))
        except queue.Full:
            logger.warning(
                f"[QUEUE_FULL] File d'analyse saturee, ligne ignoree pour {ip}",
                extra={"event": "queue_full", "ip": ip, "uri": infos["uri"]},
            )

    def _ouvrir_si_rotation(self, f, current_ino: int, current_pos: int):
        try:
            st = os.stat(self._fichier_log)
        except FileNotFoundError:
            return f, current_ino, current_pos

        if st.st_ino != current_ino or st.st_size < current_pos:
            f.close()
            new_f = open(self._fichier_log, "r", encoding="utf-8", errors="replace")
            new_ino = os.fstat(new_f.fileno()).st_ino
            logger.info(
                "Rotation ou troncature de log detectee, reouverture depuis le debut",
                extra={"event": "log_rotated"},
            )
            return new_f, new_ino, 0
        return f, current_ino, current_pos

    def arreter(self) -> None:
        self._stop_event.set()

    def lancer(self):
        while not os.path.exists(self._fichier_log):
            logger.info(f"En attente de {self._fichier_log}...")
            time.sleep(2)

        worker = threading.Thread(target=self._worker_analyse, name="sentinel-analyzer", daemon=True)
        worker.start()

        logger.info("[DEMARRAGE] Surveillance activee...", extra={"event": "watching"})
        compteur = 0
        f = open(self._fichier_log, "r", encoding="utf-8", errors="replace")
        try:
            f.seek(0, 2)
            current_ino = os.fstat(f.fileno()).st_ino
            current_pos = f.tell()
            while not self._stop_event.is_set():
                ligne = f.readline()
                if ligne:
                    current_pos = f.tell()
                    self._traiter_ligne(ligne, sync=False)
                    compteur += 1
                    if compteur % 10 == 0:
                        with self._stats_lock:
                            total_lignes = self._total_lignes
                            total_menaces = self._total_menaces
                        logger.info(
                            f"[STATS] Total: {total_lignes} | Menaces: {total_menaces}",
                            extra={
                                "event": "stats",
                                "total_lines": total_lignes,
                                "total_threats": total_menaces,
                            },
                        )
                else:
                    f, current_ino, current_pos = self._ouvrir_si_rotation(f, current_ino, current_pos)
                    time.sleep(1)
        finally:
            self._stop_event.set()
            f.close()
            worker.join(timeout=5)

if __name__ == "__main__":
    try:
        Sentinel().lancer()
    except KeyboardInterrupt:
        logger.info("[ARRET] Fin du programme.")
    except Exception as e:
        logger.critical(f"Erreur fatale : {e}")
        sys.exit(1)
