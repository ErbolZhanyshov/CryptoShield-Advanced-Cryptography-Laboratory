"""Shared session state for CryptoShield UI (key roles, recent safe events, and session lock)."""
from datetime import datetime
from typing import Callable, List, Optional, Tuple
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptoshield.crypto import modern


class SessionState:
    """Separates the local identity keypair from the trusted peer public key."""

    def __init__(self) -> None:
        self.identity_private_key: Optional[rsa.RSAPrivateKey] = None
        self.identity_public_key: Optional[rsa.RSAPublicKey] = None
        self.peer_public_key: Optional[rsa.RSAPublicKey] = None
        self.recent_events: List[Tuple[str, str, str]] = []
        self._listeners: List[Callable[[], None]] = []
        self._lock_listeners: List[Callable[[], None]] = []
        self._event_listeners: List[Callable[[], None]] = []

    def subscribe_keys(self, callback: Callable[[], None]) -> None:
        self._listeners.append(callback)

    def subscribe_lock(self, callback: Callable[[], None]) -> None:
        self._lock_listeners.append(callback)

    def subscribe_events(self, callback: Callable[[], None]) -> None:
        self._event_listeners.append(callback)

    def notify_keys(self) -> None:
        for cb in self._listeners:
            cb()

    def record_event(self, module: str, summary: str) -> None:
        """Record a non-sensitive operation summary for the dashboard activity list."""
        stamp = datetime.now().strftime("%H:%M:%S")
        self.recent_events.insert(0, (stamp, module, summary))
        self.recent_events = self.recent_events[:8]
        for cb in self._event_listeners:
            cb()

    def set_identity_keypair(
        self, private_key: rsa.RSAPrivateKey, public_key: Optional[rsa.RSAPublicKey] = None
    ) -> None:
        self.identity_private_key = private_key
        self.identity_public_key = public_key or private_key.public_key()
        self.record_event("Anahtar Yönetimi", f"RSA-{private_key.key_size} kimlik anahtarı yüklendi")
        self.notify_keys()

    def set_peer_public_key(self, public_key: rsa.RSAPublicKey) -> None:
        self.peer_public_key = public_key
        self.record_event("Anahtar Yönetimi", f"RSA-{public_key.key_size} eş açık anahtarı yüklendi")
        self.notify_keys()

    def use_identity_as_peer(self) -> None:
        if not self.identity_public_key:
            raise ValueError("Önce kimlik anahtar çiftinizi üretin veya içe aktarın.")
        self.peer_public_key = self.identity_public_key
        self.record_event("Anahtar Yönetimi", "Kimlik açık anahtarı yerel test için eş olarak atandı")
        self.notify_keys()

    def identity_fingerprint(self) -> Optional[str]:
        if not self.identity_public_key:
            return None
        return modern.public_key_fingerprint(self.identity_public_key)

    def peer_fingerprint(self) -> Optional[str]:
        if not self.peer_public_key:
            return None
        return modern.public_key_fingerprint(self.peer_public_key)

    def clear_session(self) -> None:
        self.identity_private_key = None
        self.identity_public_key = None
        self.peer_public_key = None
        self.recent_events.clear()
        for cb in self._lock_listeners:
            cb()
        for cb in self._event_listeners:
            cb()
        self.notify_keys()
