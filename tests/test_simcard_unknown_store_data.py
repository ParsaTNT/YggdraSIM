"""Unknown STORE DATA tags are rejected without damaging BPP sessions."""

from __future__ import annotations

import unittest

from SIMCARD.etsi_fs import build_default_state
from SIMCARD.sgp import SgpLogic
from SIMCARD.state import SimSgpSession


class UnknownStoreDataTests(unittest.TestCase):
    def test_unknown_tag_during_prepared_bpp_returns_6a88_and_preserves_session(self) -> None:
        state = build_default_state()
        session = SimSgpSession(
            prepare_download_done=True,
            transaction_id=bytes.fromhex("00112233445566778899AABBCCDDEEFF"),
        )
        state.sgp_session = session
        profiles_before = [
            (profile.aid, profile.iccid, profile.state) for profile in state.profiles
        ]
        notifications_before = list(state.notifications)

        response, sw1, sw2 = SgpLogic(state).handle_store_data(bytes.fromhex("8500"))

        self.assertEqual(response, b"")
        self.assertEqual((sw1, sw2), (0x6A, 0x88))
        self.assertIs(state.sgp_session, session)
        self.assertTrue(session.prepare_download_done)
        self.assertEqual(session.transaction_id, bytes.fromhex("00112233445566778899AABBCCDDEEFF"))
        self.assertIsNone(session.bpp_bsp)
        self.assertEqual(session.bpp_section, "")
        self.assertEqual(session.bpp_section_remaining, -1)
        self.assertEqual(session.pending_bpp_segments, [])
        self.assertEqual(
            [(profile.aid, profile.iccid, profile.state) for profile in state.profiles],
            profiles_before,
        )
        self.assertEqual(state.notifications, notifications_before)

    def test_unknown_tag_without_prepared_bpp_keeps_existing_6a80_behavior(self) -> None:
        state = build_default_state()

        response, sw1, sw2 = SgpLogic(state).handle_store_data(bytes.fromhex("8500"))

        self.assertEqual(response, b"")
        self.assertEqual((sw1, sw2), (0x6A, 0x80))
