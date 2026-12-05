import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from api import index


class FakeRateLimitStore:
    def __init__(self):
        self.attempts = {}

    def rpc(self, function_name, params):
        client_key = params["p_client_key"]

        if function_name == "is_admin_login_blocked":
            result = self.attempts.get(client_key, 0) >= params["p_max_attempts"]
        elif function_name == "record_admin_login_failure":
            count = self.attempts.get(client_key, 0)
            if count >= params["p_max_attempts"]:
                result = False
            else:
                self.attempts[client_key] = count + 1
                result = True
        elif function_name == "clear_admin_login_attempts":
            self.attempts.pop(client_key, None)
            result = None
        else:
            raise AssertionError(f"Unexpected RPC: {function_name}")

        return SimpleNamespace(execute=lambda: SimpleNamespace(data=result))


class FailingRateLimitStore:
    def rpc(self, _function_name, _params):
        def execute():
            raise RuntimeError("rate-limit database unavailable")

        return SimpleNamespace(execute=execute)


class AdminLoginRateLimitTests(unittest.TestCase):
    def post_login(self, client, client_ip, password):
        address = {"REMOTE_ADDR": client_ip}
        response = client.get("/view-messages-99", environ_overrides=address)
        self.assertEqual(response.status_code, 200)

        with client.session_transaction() as session:
            csrf_token = session["_csrf_token"]

        return client.post(
            "/admin-login",
            data={"csrf_token": csrf_token, "password": password},
            environ_overrides=address,
        )

    def test_limit_is_shared_across_fresh_sessions_from_same_client(self):
        store = FakeRateLimitStore()
        client_ip = "198.51.100.23"
        statuses = []

        with (
            patch.object(index, "supabase", store),
            patch.object(index, "ADMIN_PASSWORD", "expected-password"),
            patch.dict(os.environ, {"VERCEL": ""}),
        ):
            index.app.config["TESTING"] = True

            for _ in range(6):
                client = index.app.test_client()
                response = self.post_login(client, client_ip, "incorrect-password")
                statuses.append(response.status_code)

        self.assertEqual(statuses, [401, 401, 401, 401, 401, 429])

    def test_successful_login_clears_shared_failures(self):
        store = FakeRateLimitStore()
        client_ip = "198.51.100.23"

        with (
            patch.object(index, "supabase", store),
            patch.object(index, "ADMIN_PASSWORD", "expected-password"),
            patch.dict(os.environ, {"VERCEL": ""}),
        ):
            index.app.config["TESTING"] = True

            for _ in range(4):
                client = index.app.test_client()
                response = self.post_login(client, client_ip, "incorrect-password")
                self.assertEqual(response.status_code, 401)

            client = index.app.test_client()
            response = self.post_login(client, client_ip, "expected-password")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(store.attempts, {})

    def test_rate_limit_storage_failure_fails_closed(self):
        with (
            patch.object(index, "supabase", FailingRateLimitStore()),
            patch.object(index, "ADMIN_PASSWORD", "expected-password"),
            patch.dict(os.environ, {"VERCEL": ""}),
        ):
            index.app.config["TESTING"] = True
            client = index.app.test_client()
            client.get("/")

            with client.session_transaction() as session:
                csrf_token = session["_csrf_token"]

            response = client.post(
                "/admin-login",
                data={"csrf_token": csrf_token, "password": "incorrect-password"},
                environ_overrides={"REMOTE_ADDR": "198.51.100.23"},
            )

        self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
