import logging
import os
import threading
from datetime import datetime

logger = logging.getLogger("Sentinel.BanManager")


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
                            self._ips_bannies.add(ip)
            except Exception as e:
                logger.warning(f"Erreur lecture fichier banni : {e}")

    def ban_ip(self, ip: str, raison: str = "Détectée par l'IA"):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        enregistrement = f"{ip} | {timestamp} | {raison}"

        with self._lock:
            if ip in self._ips_bannies:
                return

            try:
                with open(self._fichier, "a", encoding="utf-8") as f:
                    f.write(enregistrement + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                self._ips_bannies.add(ip)
                logger.warning(
                    f"[BANNI] IP BANNIE : {enregistrement}",
                    extra={"event": "ip_banned", "ip": ip, "reason": raison},
                )
            except Exception as e:
                logger.error(f"Erreur écriture fichier banni : {e}")

    def est_bannie(self, ip: str) -> bool:
        with self._lock:
            return ip in self._ips_bannies

    @property
    def nombre_bannies(self):
        with self._lock:
            return len(self._ips_bannies)
