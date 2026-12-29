"""Tests for the standalone OAuth client example."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    "python_client", Path(__file__).resolve().parents[1] / "examples" / "python-client.py"
)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


class CallbackTest(unittest.TestCase):
    def test_reads_redirect_query_without_cgi(self):
        response = Mock(status_code=200)
        response.json.return_value = {"state": "abc"}
        with patch.dict(client.os.environ, {"QUERY_STRING": "state=abc&code=a%2Bb"}), \
             patch.object(client, "validate_parameters_somehow", create=True) as validate, \
             patch.object(client, "load_state", create=True), \
             patch.object(client, "do_stuff_with_credentials", create=True) as consume, \
             patch.object(client.requests, "get", return_value=response) as get:
            client.callback()
        validate.assert_called_once_with("abc", "a+b")
        get.assert_called_once_with("https://oauth.apache.org/token-oidc", params={"code": "a+b"})
        consume.assert_called_once_with({"state": "abc"})


if __name__ == "__main__":
    unittest.main()
