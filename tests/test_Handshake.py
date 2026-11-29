#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, '..')

from wifite.model.handshake import Handshake
import wifite.model.handshake as handshake_module
import wifite.tools.tshark as tshark_module
import wifite.tools.pyrit as pyrit_module

# Target used across the fixtures below.
TARGET_BSSID = 'A4:2B:8C:16:6B:3A'
CLIENT_BSSID = '08:66:98:B2:AB:28'
TARGET_ESSID = 'TestNet'

# tshark -Y eapol output: a full 4-way handshake (Message 1..4 of 4)
# between the target (A4:...) and a client, which is what
# Tshark._build_target_client_handshake_map expects.
TSHARK_EAPOL_OUTPUT = '\n'.join([
    '1 0.000000 %s → %s EAPOL 155 Key (Message 1 of 4)' % (TARGET_BSSID, CLIENT_BSSID),
    '2 0.001000 %s → %s EAPOL 155 Key (Message 2 of 4)' % (CLIENT_BSSID, TARGET_BSSID),
    '3 0.002000 %s → %s EAPOL 189 Key (Message 3 of 4)' % (TARGET_BSSID, CLIENT_BSSID),
    '4 0.003000 %s → %s EAPOL 155 Key (Message 4 of 4)' % (CLIENT_BSSID, TARGET_BSSID),
])

# tshark beacon-frame output used by Tshark.bssid_essid_pairs (BSSID -> ESSID).
TSHARK_BEACON_OUTPUT = (
    '1 0.0 %s x %s Beacon frame, SN=1, SSID=%s'
    % (TARGET_BSSID, CLIENT_BSSID, TARGET_ESSID)
)

# pyrit analyze output. The BSSID is lowercase because Pyrit.bssid_essid_with_handshakes
# compares bssid.lower() against the raw captured value.
PYRIT_ANALYZE_OUTPUT = '\n'.join([
    "#1: AccessPoint %s ('%s'):" % (TARGET_BSSID.lower(), TARGET_ESSID),
    '  #1: Station %s, 1 handshake(s):' % CLIENT_BSSID.lower(),
    '      #1: HMAC_SHA1_AES, good, spread 1',
])

COWPATTY_OUTPUT = 'Collected all necessary data to mount crack against WPA2/PSK passphrase.'

AIRCRACK_OUTPUT = 'Passphrase not in dictionary'


def _as_text(command):
    ''' Normalise a Process command (str or list) to a single string. '''
    if isinstance(command, (list, tuple)):
        return ' '.join(command)
    return command


def fake_process_stdout(command):
    ''' Return canned tool output based on the command being "run". '''
    text = _as_text(command)
    if 'pyrit' in text:
        return PYRIT_ANALYZE_OUTPUT
    if 'cowpatty' in text:
        return COWPATTY_OUTPUT
    if 'type_subtype' in text:
        # Tshark.bssid_essid_pairs beacon filter
        return TSHARK_BEACON_OUTPUT
    if 'eapol' in text:
        # Tshark.bssids_with_handshakes handshake filter
        return TSHARK_EAPOL_OUTPUT
    return ''


def fake_process_call(command, cwd=None, shell=False):
    ''' Stand-in for Process.call (used by aircrack_handshakes). '''
    text = _as_text(command)
    if 'aircrack-ng' in text:
        return (AIRCRACK_OUTPUT, '')
    return ('', '')


class FakeProcess(object):
    ''' Minimal Process replacement that never spawns a real subprocess. '''
    def __init__(self, command, devnull=False, stdout=None, stderr=None,
                 cwd=None, bufsize=0):
        self.command = command
        self.pid = None

    @staticmethod
    def exists(program):
        return True

    @staticmethod
    def call(command, cwd=None, shell=False):
        return fake_process_call(command, cwd=cwd, shell=shell)

    def stdout(self):
        return fake_process_stdout(self.command)

    def stderr(self):
        return ''

    def wait(self):
        pass

    def poll(self):
        return 0


class TestHandshake(unittest.TestCase):
    ''' Test suite for Handshake detection, with external tools mocked out. '''

    def setUp(self):
        # Each of these modules did `from ..util.process import Process`, so the
        # name must be replaced in each module that references it. FakeProcess
        # never spawns a real subprocess and returns the canned tool output above.
        for module in (handshake_module, tshark_module, pyrit_module):
            patcher = mock.patch.object(module, 'Process', FakeProcess)
            patcher.start()
            self.addCleanup(patcher.stop)

    def getFile(self, filename):
        ''' Helper method to resolve a fixture path. '''
        this_dir = os.path.dirname(os.path.abspath(__file__))
        return os.path.join(this_dir, 'files', filename)

    def makeHandshake(self):
        return Handshake(self.getFile('handshake_exists.cap'), bssid=TARGET_BSSID)

    def testAnalyze(self):
        hs = self.makeHandshake()
        # Should not raise with the mocked tool output.
        hs.analyze()

    def testHandshakeTshark(self):
        hs = self.makeHandshake()
        self.assertGreater(len(hs.tshark_handshakes()), 0)

    def testHandshakePyrit(self):
        hs = self.makeHandshake()
        self.assertGreater(len(hs.pyrit_handshakes()), 0)

    def testHandshakeCowpatty(self):
        hs = self.makeHandshake()
        hs.divine_bssid_and_essid()
        self.assertGreater(len(hs.cowpatty_handshakes()), 0)

    def testHandshakeAircrack(self):
        hs = self.makeHandshake()
        self.assertGreater(len(hs.aircrack_handshakes()), 0)


if __name__ == '__main__':
    unittest.main()
