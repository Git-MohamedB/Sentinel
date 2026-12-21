import ipaddress
import logging
import os
import re
import threading
from datetime import datetime, timedelta

logger = logging.getLogger("Sentinel.BanManager")

_UNSAFE_REASON_RE = re.compile(r"[\r\n|]+")
_TS_FORMAT = "%Y-%m-%d %H:%M:%S"
_DEFAULT_BAN_TTL_SECONDS = 86400


def _parse_ban_ttl_seconds(explicit_ttl: int | None) -> int:
    if explicit_ttl is not None:
        return max(0, int(explicit_ttl))
    raw = os.getenv("BAN_TTL_SECONDS", str(_DEFAULT_BAN_TTL_SECONDS))
    try:
        return max(0, int(raw))
    except ValueError:
        return _DEFAULT_BAN_TTL_SECONDS


class GestionnaireBannissement:
    """
    Classe responsable du bannissement des adresses IP avec expiration TTL et compaction.
    """

    def __init__(self, fichier_banni: str = None, ban_ttl_seconds: int | None = None):
        self._fichier = fichier_banni or os.getenv("BANNED_FILE", "/app/data/banned_ips.txt")
        self._ban_ttl_seconds = _parse_ban_ttl_seconds(ban_ttl_seconds)
        self._lock = threading.Lock()
        self._ips_bannies: dict[str, tuple[datetime, str]] = {}
        self._charger_ips_existantes()
        logger.info(f"GestionnaireBannissement initialisé sur {self._fichier}")

    def _is_expired(self, banned_at: datetime, now: datetime) -> bool:
        if self._ban_ttl_seconds <= 0:
            return False
        return (now - banned_at) > timedelta(seconds=self._ban_ttl_seconds)

    def _rewrite_locked(self) -> None:
        with open(self._fichier, "w", encoding="utf-8") as f:
            for ip, (banned_at, reason) in self._ips_bannies.items():
                f.write(f"{ip} | {banned_at.strftime(_TS_FORMAT)} | {reason}\n")
            f.flush()
            os.fsync(f.fileno())

    def _charger_ips_existantes(self):
        if os.path.exists(self._fichier):
            now = datetime.now()
            dropped = 0
            try:
                with open(self._fichier, "r", encoding="utf-8") as f:
                    for ligne in f:
                        parts = [p.strip() for p in ligne.split("|")]
                        if not parts or not parts[0]:
                            continue
                        try:
                            normalized_ip = str(ipaddress.ip_address(parts[0]))
                        except ValueError:
                            continue
                        banned_at = now
                        if len(parts) >= 2 and parts[1]:
                            try:
                                banned_at = datetime.strptime(parts[1], _TS_FORMAT)
                            except ValueError:
                                banned_at = now
                        reason = parts[2] if len(parts) >= 3 and parts[2] else "Détectée par l'IA"
                        if self._is_expired(banned_at, now):
                            dropped += 1
                            continue
                        self._ips_bannies[normalized_ip] = (banned_at, reason)
                if dropped > 0:
                    self._rewrite_locked()
            except Exception as e:
                logger.warning(f"Erreur lecture fichier banni : {e}")

    def prune_expired(self, now: datetime | None = None) -> int:
        """Supprime les bannissements expires en memoire et compacte le fichier sur disque."""
        if self._ban_ttl_seconds <= 0:
            return 0
        current = now or datetime.now()
        with self._lock:
            expired = [ip for ip, (ts, _) in self._ips_bannies.items() if self._is_expired(ts, current)]
            if not expired:
                return 0
            for ip in expired:
                del self._ips_bannies[ip]
            try:
                self._rewrite_locked()
            except Exception as e:
                logger.error(f"Erreur compaction fichier banni : {e}")
            return len(expired)

    def ban_ip(self, ip: str, raison: str = "Détectée par l'IA") -> bool:
        try:
            normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            logger.warning("Tentative de bannissement rejetee : IP invalide", extra={"event": "invalid_ban_ip"})
            return False

        safe_reason = _UNSAFE_REASON_RE.sub(" ", str(raison)).strip()[:200] or "Détectée par l'IA"
        now = datetime.now()
        timestamp = now.strftime(_TS_FORMAT)
        enregistrement = f"{normalized_ip} | {timestamp} | {safe_reason}"

        with self._lock:
            expired_ips = [k for k, (ts, _) in self._ips_bannies.items() if self._is_expired(ts, now)]
            for k in expired_ips:
                del self._ips_bannies[k]

            if normalized_ip in self._ips_bannies:
                return False

            try:
                self._ips_bannies[normalized_ip] = (now, safe_reason)
                if expired_ips:
                    self._rewrite_locked()
                else:
                    with open(self._fichier, "a", encoding="utf-8") as f:
                        f.write(enregistrement + "\n")
                        f.flush()
                        os.fsync(f.fileno())
                logger.warning(
                    f"[BANNI] IP BANNIE : {enregistrement}",
                    extra={"event": "ip_banned", "ip": normalized_ip, "reason": safe_reason},
                )
                return True
            except Exception as e:
                self._ips_bannies.pop(normalized_ip, None)
                logger.error(f"Erreur écriture fichier banni : {e}")
                return False

    def est_bannie(self, ip: str) -> bool:
        try:
            normalized_ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            return False
        now = datetime.now()
        with self._lock:
            entry = self._ips_bannies.get(normalized_ip)
            if entry is None:
                return False
            if self._is_expired(entry[0], now):
                del self._ips_bannies[normalized_ip]
                return False
            return True

    @property
    def nombre_bannies(self):
        with self._lock:
            return len(self._ips_bannies)
