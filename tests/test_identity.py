"""Tests for node identity resolution."""

import unittest
from unittest.mock import patch

import loggy


def address(name):
    return (None, None, None, name, None)


class HostIdentityTest(unittest.TestCase):
    @patch("loggy.socket.getaddrinfo")
    @patch("loggy.socket.gethostname", return_value="node.example.org")
    def test_existing_fqdn_is_preserved(self, hostname, lookup):
        self.assertEqual(loggy.who_am_i(), "node.example.org")
        lookup.assert_not_called()

    @patch("loggy.socket.getaddrinfo", return_value=[
        address("other.example.org"), address("NODE.example.org")])
    @patch("loggy.socket.gethostname", return_value="node")
    def test_matching_name_is_preferred(self, hostname, lookup):
        self.assertEqual(loggy.who_am_i(), "NODE.example.org")

    @patch("loggy.socket.getaddrinfo", return_value=[address("short"), address("127.0.0.1")])
    @patch("loggy.socket.getfqdn", return_value="node.example.org")
    @patch("loggy.socket.gethostname", return_value="node")
    def test_invalid_canonical_names_use_fallback(self, hostname, fqdn, lookup):
        self.assertEqual(loggy.who_am_i(), "node.example.org")

    @patch("loggy.socket.getaddrinfo", side_effect=OSError)
    @patch("loggy.socket.getfqdn", return_value="node")
    @patch("loggy.socket.gethostname", return_value="node")
    def test_unavailable_dns_uses_hostname(self, hostname, fqdn, lookup):
        self.assertEqual(loggy.who_am_i(), "node")
