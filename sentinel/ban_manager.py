import ipaddress
import logging
import os
import re
import threading
from datetime import datetime

logger = logging.getLogger("Sentinel.BanManager")

_UNSAFE_REASON_RE = re.compile(r"[\r\n|]+")


class GestionnaireBannissement:
    """
    Classe responsable du bannissement simulé des adresses IP.
    """

    def __init__(self, fichier_banni: str = None):
        self._fichier = fichier_banni or os.getenv("BANNED_FILE", "/app/data/banned_ips.txt")
        self._lock = threading.Lock()
        self._ips_bannies = set()
        self._charger_ips_existantes()
        logger.info(f"GestionnaireBannissement initialisé sur {self._fichier}")

    def _charger_ips_existantes(self):
        if os.path.exists(self._fichier):
            try:
                with open(self._fichier, "r", encoding="utf-8") as f:
                    for ligne in f:
                        ip = ligne.split("|")[0].strip()
                        if ip:
                            try:
                                self._ips_bannies.add(str(ipaddress.ip_address(ip)))
                            except ValueError:
                                continue
            except Exception as e:
                logger.warning(f"Erreur lecture fichier banni : {e}")

    def ban_ip(self, ip: str, raison: str = "Détectée par l'IA") -> bool:
        try:
            normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            logger.warning("Tentative de bannissement rejetee : IP invalide", extra={"event": "invalid_ban_ip"})
            return False

        safe_reason = _UNSAFE_REASON_RE.sub(" ", str(raison)).strip()[:200] or "Détectée par l'IA"
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        enregistrement = f"{normalized_ip} | {timestamp} | {safe_reason}"

        with self._lock:
            if normalized_ip in self._ips_bannies:
                return False

            try:
                with open(self._fichier, "a", encoding="utf-8") as f:
                    f.write(enregistrement + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                self._ips_bannies.add(normalized_ip)
                logger.warning(
                    f"[BANNI] IP BANNIE : {enregistrement}",
                    extra={"event": "ip_banned", "ip": normalized_ip, "reason": safe_reason},
                )
                return True
            except Exception as e:
                logger.error(f"Erreur écriture fichier banni : {e}")
                return False

    def est_bannie(self, ip: str) -> bool:
        try:
            normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            return False
        with self._lock:
            return normalized_ip in self._ips_bannies

    @property
    def nombre_bannies(self):
        with self._lock:
            return len(self._ips_bannies)
