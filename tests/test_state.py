import unittest

from cryptoshield.crypto import modern
from cryptoshield.ui.state import SessionState


class SessionStateTests(unittest.TestCase):
    def test_identity_peer_separation_and_clear(self):
        state = SessionState()
        priv_a, pub_a = modern.generate_rsa_keypair(2048)
        _, pub_b = modern.generate_rsa_keypair(2048)

        state.set_identity_keypair(priv_a)
        state.set_peer_public_key(pub_b)

        self.assertEqual(
            state.identity_fingerprint(),
            modern.public_key_fingerprint(pub_a),
        )
        self.assertEqual(
            state.peer_fingerprint(),
            modern.public_key_fingerprint(pub_b),
        )
        self.assertNotEqual(state.identity_fingerprint(), state.peer_fingerprint())

        locked = []
        state.subscribe_lock(lambda: locked.append(True))
        state.clear_session()

        self.assertIsNone(state.identity_private_key)
        self.assertIsNone(state.identity_public_key)
        self.assertIsNone(state.peer_public_key)
        self.assertEqual(locked, [True])


if __name__ == "__main__":
    unittest.main()
