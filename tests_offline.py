# Offline debugging tests for the reconstructed prsocial Python package.
# Dummy cookie values only. All HTTP is mocked: requests/rich are stubbed
# before import, so no network access is possible from this script.
import base64
import contextlib
import io
import json
import os
import queue
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# Fake requests
# --------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data

    def json(self):
        if self._json is None:
            return json.loads(self.text)
        return self._json


class FakeCookies:
    def __init__(self):
        self.jar = {}

    def set(self, name, value, domain=None):
        self.jar[name] = value


class FakeSession:
    handler = None          # class-level: fn(method, url, kwargs) -> FakeResponse
    instances = []

    def __init__(self):
        self.headers = {}
        self.cookies = FakeCookies()
        self.proxies = {}
        self.trust_env = True
        self.calls = []
        FakeSession.instances.append(self)

    def get(self, url, **kw):
        return self._call("GET", url, kw)

    def post(self, url, **kw):
        return self._call("POST", url, kw)

    def _call(self, method, url, kw):
        self.calls.append((method, url, kw))
        if FakeSession.handler is None:
            raise AssertionError(f"unmocked HTTP {method} {url}")
        return FakeSession.handler(method, url, kw)


requests_stub = types.ModuleType("requests")
requests_stub.Session = FakeSession
requests_stub.Response = FakeResponse
sys.modules.setdefault("requests", requests_stub)
# Force the stub even if real requests exists: guarantees no network.
sys.modules["requests"] = requests_stub


# --------------------------------------------------------------------------
# Fake rich (only what botprsocial_tui touches at import/render time)
# --------------------------------------------------------------------------
class FakeText:
    def __init__(self, text="", style=None):
        self.parts = [str(text)]
        self.no_wrap = False
        self.overflow = None

    def append(self, text, style=None):
        self.parts.append(str(text))

    @property
    def plain(self):
        return "".join(self.parts)


class FakeGroup:
    def __init__(self, *items):
        self.items = items


class FakePanel:
    def __init__(self, body, **kw):
        self.body = body
        self.kw = kw


class FakeTable:
    def __init__(self, *a, **kw):
        self.rows = []

    @classmethod
    def grid(cls, *a, **kw):
        return cls()

    def add_column(self, *a, **kw):
        pass

    def add_row(self, *cells):
        self.rows.append(cells)


class FakeAlign:
    @staticmethod
    def center(x):
        return x


class FakeConsole:
    width = 100
    height = 40

    def print(self, *a, **kw):
        pass

    @contextlib.contextmanager
    def status(self, *a, **kw):
        yield


class FakeLive:
    def __init__(self, *a, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def update(self, *a):
        pass


def _rich_module(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    sys.modules[name] = mod
    return mod


_rich_module("rich", box=types.SimpleNamespace(ROUNDED="rounded"))
_rich_module("rich.align", Align=FakeAlign)
_rich_module("rich.console", Console=FakeConsole, Group=FakeGroup)
_rich_module("rich.live", Live=FakeLive)
_rich_module("rich.panel", Panel=FakePanel)
_rich_module("rich.table", Table=FakeTable)
_rich_module("rich.text", Text=FakeText)

import pr_social_logging as prlog  # noqa: E402
import botprsocial_core as follow  # noqa: E402
import botprsocial_tui as tui  # noqa: E402

DUMMY_IG = {"sessionid": "dummy-session", "ds_user_id": "123",
            "csrftoken": "dummy-csrf"}
DUMMY_PR = {"token": "dummy.dummy.dummy", "door": "new"}


def dummy_jwt(exp=9999999999):
    def b64(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj).encode()).decode().rstrip("=")
    return b64({"alg": "HS256"}) + "." + b64({"id": 1, "exp": exp}) + ".sig"


PROFILE_HTML = (
    '"actorID":"123" "DTSGInitData",[],{"token":"dtsg-dummy"} '
    '"LSD",[],{"token":"lsd-dummy"} "target_id":"456" '
    '"csrf_token":"dummy-csrf" "haste_session":"hs"')
MEDIA_HTML = (
    '"actorID":"123" "DTSGInitData",[],{"token":"dtsg-dummy"} '
    '"LSD",[],{"token":"lsd-dummy"} "media_id":"789" '
    '"csrf_token":"dummy-csrf"')


class Base(unittest.TestCase):
    def setUp(self):
        FakeSession.handler = None
        FakeSession.instances = []
        follow.DOC_ID_CACHE.clear()
        follow.BUNDLE_CACHE.clear()


class TestCookies(Base):
    def test_parse_header(self):
        raw = "sessionid=dummy-session; ds_user_id=123; csrftoken=dummy-csrf;"
        self.assertEqual(tui.parse_cookie_input(raw), DUMMY_IG)

    def test_parse_cookie_editor_list(self):
        raw = json.dumps([{"name": k, "value": v} for k, v in DUMMY_IG.items()])
        self.assertEqual(tui.parse_cookie_input(raw), DUMMY_IG)

    def test_parse_dict_and_nested(self):
        self.assertEqual(tui.parse_cookie_input(json.dumps(DUMMY_PR)), DUMMY_PR)
        nested = json.dumps({"cookies": [{"name": "token", "value": "x"},
                                         {"name": "door", "value": "new"}]})
        self.assertEqual(tui.parse_cookie_input(nested),
                         {"token": "x", "door": "new"})

    def test_parse_empty_and_garbage(self):
        self.assertEqual(tui.parse_cookie_input(""), {})
        self.assertEqual(tui.parse_cookie_input("noequals"), {})

    def test_summary_masks_values(self):
        s = tui.cookie_summary(DUMMY_IG, ["sessionid", "ds_user_id"],
                               "raw-length")
        self.assertNotIn("dummy-session", s.plain)
        self.assertIn("sessionid", s.plain)

    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            pr_path = os.path.join(d, "sub", "cookies.json")
            tui.save_pr_cookie(pr_path, DUMMY_PR)
            self.assertEqual(follow.load_pr_cookie(pr_path),
                             ("dummy.dummy.dummy", "new"))
            ig_dir = os.path.join(d, "ig_cookies")
            tui.save_ig_cookie(ig_dir, DUMMY_IG)
            accounts = follow.load_accounts(ig_dir)
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].cookies.get("sessionid"),
                             "dummy-session")
            self.assertEqual(accounts[0].ds_user_id, "123")

    def test_load_accounts_web_pairing(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.json"), "w") as f:
                json.dump([{"name": "sessionid", "value": "dummy-session"}], f)
            with open(os.path.join(d, "a.web.json"), "w") as f:
                json.dump([{"name": "sessionid", "value": "dummy-web"},
                           {"name": "ds_user_id", "value": "123"}], f)
            with open(os.path.join(d, "b.json"), "w") as f:
                json.dump([{"name": "csrftoken", "value": "x"}], f)
            accounts = follow.load_accounts(d)
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].web_cookies["sessionid"], "dummy-web")


class TestValidateCheck(Base):
    def test_validate_and_check_pr_success(self):
        FakeSession.handler = lambda m, u, kw: FakeResponse(
            200, json_data={"ok": True,
                            "user": {"username": "dummy", "status": "active"}})
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cookies.json")
            ok, msg = tui.validate_and_save_pr(path, DUMMY_PR)
            self.assertTrue(ok, msg)
            self.assertTrue(os.path.exists(path))
            ok, msg, token, door = tui.check_pr_cookie_valid(path)
            self.assertTrue(ok, msg)
            self.assertEqual((token, door), ("dummy.dummy.dummy", "new"))

    def test_validate_pr_failures(self):
        ok, _ = tui.validate_and_save_pr("x.json", {"door": "new"})
        self.assertFalse(ok)
        FakeSession.handler = lambda m, u, kw: FakeResponse(401, text="no")
        ok, msg = tui.validate_and_save_pr("x.json", DUMMY_PR)
        self.assertFalse(ok)
        FakeSession.handler = lambda m, u, kw: FakeResponse(
            200, json_data=["not", "a", "dict"])
        ok, msg = tui.validate_and_save_pr("x.json", DUMMY_PR)
        self.assertFalse(ok)

    def test_check_pr_missing_and_empty_token(self):
        ok, *_ = tui.check_pr_cookie_valid("/nonexistent/cookies.json")
        self.assertFalse(ok)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cookies.json")
            with open(path, "w") as f:
                json.dump([{"name": "door", "value": "new"}], f)
            ok, msg, token, door = tui.check_pr_cookie_valid(path)
            self.assertFalse(ok)
            self.assertEqual(door, "new")

    def test_validate_and_check_ig(self):
        seen = {}

        class FakeClient:
            def __init__(self, acc, log_fn=None, proxy=""):
                seen["acc"] = acc
                seen["log_fn"] = log_fn
                seen["proxy"] = proxy

            def verify_session(self):
                return True

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tui, "IGClient", FakeClient):
            ok, msg = tui.validate_and_save_ig(d, DUMMY_IG)
            self.assertTrue(ok, msg)
            self.assertTrue(callable(seen["log_fn"]))
            ok, msg, label = tui.check_ig_cookie_valid(d)
            self.assertTrue(ok, msg)
            self.assertIn("123", label)
            # tmp probe file must be cleaned up
            self.assertFalse(os.path.exists(os.path.join(d, "_tmp_probe.json")))

    def test_validate_ig_missing_sessionid_and_invalid(self):
        ok, _ = tui.validate_and_save_ig("ig_cookies", {"ds_user_id": "123"})

        class DeadClient:
            def __init__(self, acc, log_fn=None, proxy=""):
                pass

            def verify_session(self):
                return False

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tui, "IGClient", DeadClient):
            ok2, _ = tui.validate_and_save_ig(d, DUMMY_IG)
            self.assertFalse(ok2)
            self.assertEqual(os.listdir(d), [])
        self.assertFalse(ok)


class TestIGClient(Base):
    def make_client(self):
        acc = follow.IGAccount(label="dummy", cookies=dict(DUMMY_IG),
                               ds_user_id="123")
        return follow.IGClient(acc, log_fn=lambda *a: None)

    def test_verify_session_logged_in_page(self):
        FakeSession.handler = lambda m, u, kw: FakeResponse(200, PROFILE_HTML)
        self.assertTrue(self.make_client().verify_session())

    def test_verify_session_login_page_is_false(self):
        # Cookies present but page has no actorID (expired session):
        # verify must not fall back to cookie values and claim success.
        FakeSession.handler = lambda m, u, kw: FakeResponse(
            200, "<html>login page not-logged-in</html>")
        self.assertFalse(self.make_client().verify_session())

    def test_verify_session_http_error(self):
        FakeSession.handler = lambda m, u, kw: FakeResponse(401, PROFILE_HTML)
        self.assertFalse(self.make_client().verify_session())

    def route(self, graphql_text='{"following":true}'):
        def handler(method, url, kw):
            if url.endswith("/api/graphql"):
                return FakeResponse(200, graphql_text)
            if "/api/v1/web/likes/" in url:
                return FakeResponse(200, '{"status": "ok"}')
            if "/api/v1/web/comments/" in url:
                return FakeResponse(200, '{"status": "ok"}')
            if "/p/" in url or "/reel/" in url:
                return FakeResponse(200, MEDIA_HTML)
            return FakeResponse(200, PROFILE_HTML)
        return handler

    def test_follow_payload(self):
        FakeSession.handler = self.route()
        client = self.make_client()
        with mock.patch.object(follow, "resolve_doc_id",
                               return_value="999"), \
                mock.patch.object(follow.time, "sleep", lambda s: None):
            ok, msg = client.follow("targetuser")
        self.assertTrue(ok, msg)
        post = [c for c in client.s_web.calls if c[0] == "POST"][0]
        self.assertTrue(post[1].endswith("/api/graphql"))
        payload = post[2]["data"]
        self.assertEqual(payload["doc_id"], "999")
        variables = json.loads(payload["variables"])
        self.assertEqual(variables["target_user_id"], "456")
        self.assertEqual(payload["fb_dtsg"], "dtsg-dummy")

    def test_like_rest_and_comment(self):
        FakeSession.handler = self.route()
        client = self.make_client()
        with mock.patch.object(follow, "resolve_doc_id",
                               return_value="999"), \
                mock.patch.object(follow.time, "sleep", lambda s: None):
            ok, msg = client.like("https://www.instagram.com/p/ABC123/")
            self.assertTrue(ok, msg)
            ok, msg = client.comment("https://www.instagram.com/p/ABC123/",
                                     "halo dummy")
            self.assertTrue(ok, msg)

    def test_follow_feedback(self):
        FakeSession.handler = self.route('{"feedback_required":true}')
        client = self.make_client()
        with mock.patch.object(follow, "resolve_doc_id",
                               return_value="999"), \
                mock.patch.object(follow.time, "sleep", lambda s: None):
            ok, msg = client.follow("targetuser")
        self.assertFalse(ok)
        self.assertEqual(msg, "FeedbackRequired")


class TestPRAPI(Base):
    def test_task_and_wallet_urls(self):
        FakeSession.handler = lambda m, u, kw: FakeResponse(
            200, json_data={"ok": True})
        api = follow.PRSocialAPI("dummy.dummy.dummy", "new",
                                 log_fn=lambda *a: None)
        api.task_start(7)
        api.task_check(7)
        api.task_cancel(7)
        api.wallet()
        urls = [(m, u) for m, u, kw in api.s.calls]
        self.assertEqual(urls, [
            ("POST", "https://pr.social/api/tasks/7/start"),
            ("POST", "https://pr.social/api/tasks/7/api-check"),
            ("POST", "https://pr.social/api/tasks/7/cancel"),
            ("GET", "https://pr.social/api/cabinet/wallet/list"),
        ])

    def test_fetch_all_tasks_pagination_dedupe_sort(self):
        # Real response shape (decompiled original + live log 2026-12-26):
        # {"list": {"rows": [...], "pages": N}} — flattening this wrongly
        # made fetch return 0 tasks despite a 3.5 KB response body.
        pages = {
            1: {"list": {"rows": [{"id": 1, "reward": "0.5"},
                                  {"id": 2, "reward": 2}], "pages": 2}},
            2: {"list": {"rows": [{"id": 2, "reward": 2},
                                  {"id": 3, "reward": "bukan-angka"}],
                         "pages": 2}},
        }
        FakeSession.handler = lambda m, u, kw: FakeResponse(
            200, json_data=pages[kw["params"]["p"]])
        api = follow.PRSocialAPI("dummy.dummy.dummy", "new",
                                 log_fn=lambda *a: None)
        with mock.patch.object(follow.time, "sleep", lambda s: None):
            rows = api.fetch_all_tasks("instagram", 10)
        self.assertEqual([r["id"] for r in rows], [2, 1, 3])
        # Original sends only p/net/sort, net = platform.
        self.assertEqual(api.s.calls[0][2]["params"],
                         {"p": 1, "net": "instagram", "sort": "reward"})

    def test_fetch_all_tasks_max_pages_zero_means_default(self):
        # TUI passes --max-pages default 0; that must not mean "fetch none".
        FakeSession.handler = lambda m, u, kw: FakeResponse(
            200, json_data={"list": {"rows": [{"id": 1, "reward": 1}],
                                     "pages": 1}})
        api = follow.PRSocialAPI("dummy.dummy.dummy", "new",
                                 log_fn=lambda *a: None)
        rows = api.fetch_all_tasks("instagram", 0)
        self.assertEqual(len(rows), 1)

    def test_fetch_platform_stats_list_key(self):
        FakeSession.handler = lambda m, u, kw: FakeResponse(200, json_data={
            "list": {"rows": [{"status": "pending"}, {"status": "approved"},
                              {"status": "rejected"}], "pages": 1}})
        counts = tui.fetch_platform_stats("dummy.dummy.dummy", "new")
        self.assertEqual(counts, {"tugas": 3, "pending": 1,
                                  "approved": 1, "rejected": 1})


class TestExecutor(Base):
    def run_with_fakes(self, cfg, api, client):
        log_q, stats, stop = queue.Queue(), {}, threading.Event()
        api.stop = stop
        with mock.patch.object(follow, "PRSocialAPI",
                               lambda *a, **kw: api), \
                mock.patch.object(follow, "IGClient",
                                  lambda *a, **kw: client), \
                mock.patch.object(follow, "pre_action_delay",
                                  lambda *a, **kw: None), \
                mock.patch.object(follow.time, "sleep", lambda s: None):
            follow.run_executor(cfg, log_q, stats, stop)
        lines = []
        while not log_q.empty():
            lines.append(log_q.get_nowait())
        return lines, stats

    def cfg(self, **kw):
        acc = follow.IGAccount(label="dummy", cookies=dict(DUMMY_IG))
        base = dict(token="dummy.dummy.dummy", door="new", accounts=[acc],
                    poll_interval=0, poll_timeout=5)
        base.update(kw)
        return follow.Config(**base)

    def test_dry_run(self):
        class API:
            calls = 0

            def fetch_all_tasks(self, *a):
                self.calls += 1
                if self.calls > 1:
                    self.stop.set()
                return [{"id": 1, "type": "follow",
                         "target_username": "targetuser", "reward": 1}]

            def task_start(self, tid):
                raise AssertionError("dry-run must not start tasks")

        class Client:
            def verify_session(self):
                return True

        lines, stats = self.run_with_fakes(self.cfg(dry_run=True), API(),
                                           Client())
        self.assertTrue(any("[dry]" in ln for ln in lines), lines)

    def test_empty_tasks_then_stop(self):
        class API:
            def fetch_all_tasks(self, *a):
                self.stop.set()
                return []

        class Client:
            def verify_session(self):
                return True

        lines, stats = self.run_with_fakes(self.cfg(), API(), Client())
        self.assertTrue(any("[idle]" in ln for ln in lines), lines)

    def test_no_valid_account(self):
        class API:
            pass

        class Client:
            def verify_session(self):
                return False

        lines, stats = self.run_with_fakes(self.cfg(), API(), Client())
        self.assertTrue(any("nggak ada akun" in ln for ln in lines), lines)

    def test_daily_target_reached(self):
        class API:
            def fetch_all_tasks(self, *a):
                return [{"id": 1, "type": "follow",
                         "target_username": "targetuser", "reward": 1}]

            def task_start(self, tid):
                return FakeResponse(200, json_data={"ok": True})

            def task_check(self, tid):
                return FakeResponse(200, json_data={
                    "eligible": True, "status": "success"})

            def task_cancel(self, tid):
                return FakeResponse(200, json_data={})

        class Client:
            def verify_session(self):
                return True

            def follow(self, username):
                return True, "Follow sukses"

        lines, stats = self.run_with_fakes(self.cfg(daily_target=1), API(),
                                           Client())
        self.assertEqual(stats.get("completed"), 1)
        self.assertTrue(any("target harian" in ln for ln in lines), lines)


class TestHelpers(Base):
    def test_jwt_dummy(self):
        tok = dummy_jwt()
        self.assertEqual(follow.decode_jwt_payload(tok)["id"], 1)
        self.assertGreater(follow.jwt_remaining(tok), 0)
        self.assertEqual(follow.jwt_remaining("bukan-jwt"), 0.0)
        list_payload = "x." + base64.urlsafe_b64encode(
            b"[1,2]").decode().rstrip("=") + ".y"
        self.assertEqual(follow.jwt_remaining(list_payload), 0.0)

    def test_classify_start_failure(self):
        self.assertEqual(
            follow.classify_start_failure(400, '{"message":"places taken"}')[0],
            "places")
        self.assertEqual(follow.classify_start_failure(429, "slow")[0],
                         "limit")
        # Live 2026-12-26: cooldown pendek, bukan limit keras.
        self.assertEqual(follow.classify_start_failure(
            429, '{"message":"Please wait 4s before taking a new task."}')[0],
            "wait")
        # Dashboard countdown real-time dari baris [cooldown].
        state = tui.State()
        tui.apply_line(state, "[cooldown] 5s server #7: Please wait 4s")
        self.assertEqual(state.stage, "cooldown")
        self.assertGreater(state.cooldown_until, tui.time.time() + 4)
        self.assertEqual(follow.classify_start_failure(401, "no")[0], "auth")
        self.assertEqual(follow.classify_start_failure(500, "<b>err</b>")[0],
                         "fail")

    def test_extract_target_and_comment(self):
        row = {"type": "comment", "url": "https://www.instagram.com/p/ABC/",
               "comment_text": "halo dummy"}
        act, user, url = follow.extract_ig_target(row)
        self.assertEqual(act, "comment")
        self.assertIn("/p/ABC/", url)
        self.assertEqual(follow.extract_comment_text(row), "halo dummy")
        act, user, url = follow.extract_ig_target(
            {"target_username": "@targetuser"})
        self.assertEqual((act, user), ("follow", "targetuser"))

    def test_proxy_helpers(self):
        self.assertEqual(follow.normalize_proxy(""), "")
        self.assertEqual(follow.normalize_proxy("127.0.0.1:8080"),
                         "http://127.0.0.1:8080")
        with self.assertRaises(ValueError):
            follow.normalize_proxy("ftp://127.0.0.1:21")
        self.assertNotIn("secret", follow.mask_proxy(
            "http://user:secret@127.0.0.1:8080"))

    def test_tui_apply_line_executor_done(self):
        state = tui.State()
        tui.apply_line(state, "[task] #7 follow @targetuser reward=0.5 "
                              "url=https://www.instagram.com/targetuser/")
        self.assertEqual(state.current_user, "targetuser")
        tui.apply_line(state, "[done] #7 selesai (1 task)")
        self.assertEqual(state.processed, 1)
        self.assertEqual(state.total_success, 1)

    def test_tui_stats_view_maps_executor_keys(self):
        state = tui.State()
        state.stats_raw = {"completed": 3, "failed": 1, "start_failed": 2,
                           "shield_feedback": 1}
        view = state.stats_view()
        self.assertEqual(view["ok"], 3)
        self.assertEqual(view["verified"], 3)
        self.assertEqual(view["error"], 3)
        self.assertEqual(view["feedback"], 1)

    def test_dashboard_render(self):
        dash = tui.Dashboard(FakeConsole(), tui.State())
        self.assertIsNotNone(dash.render())

    def test_cli_help(self):
        for mod in (follow, tui):
            with mock.patch.object(sys, "argv", ["prog", "--help"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    mod.main()
            self.assertEqual(cm.exception.code, 0)



class TestLoginFlowAndFeedback(Base):
    def test_login_flow_with_valid_saved_cookies(self):
        acc = follow.IGAccount(label="dummy", cookies=dict(DUMMY_IG))
        with mock.patch.object(tui, "check_pr_cookie_valid",
                               return_value=(True, "@dummy",
                                             "dummy.dummy.dummy", "new")), \
                mock.patch.object(tui, "check_ig_cookie_valid",
                                  return_value=(True, "ds_user_id 123",
                                                "ds_user_id 123")), \
                mock.patch.object(tui, "load_accounts",
                                  return_value=[acc]):
            token, door, accounts = tui.login_flow(
                FakeConsole(), "cookies.json", "ig_cookies")
        self.assertEqual((token, door), ("dummy.dummy.dummy", "new"))
        self.assertEqual(accounts, [acc])

    def test_executor_feedback_cancels_task(self):
        class API:
            cancelled = []

            fetches = 0

            def fetch_all_tasks(self, *a):
                self.fetches += 1
                if self.fetches > 1:
                    self.stop.set()
                return [{"id": 9, "type": "follow",
                         "target_username": "targetuser", "reward": 1}]

            def task_start(self, tid):
                return FakeResponse(200, json_data={"ok": True})

            def task_cancel(self, tid):
                self.cancelled.append(tid)
                self.stop.set()  # jangan tunggu cooldown feedback 120s
                return FakeResponse(200, json_data={})

        class Client:
            def verify_session(self):
                return True

            def follow(self, username):
                return False, "FeedbackRequired"

        api = API()
        lines, stats = TestExecutor().run_with_fakes(
            TestExecutor().cfg(), api, Client())
        self.assertEqual(api.cancelled, [9])
        self.assertEqual(stats.get("shield_feedback"), 1)


class TestLogging(Base):
    SECRETS = ["dummy-session-SECRET", "dummy-csrf-SECRET",
               "dummy-token-SECRET", "dummy-door-SECRET",
               "dtsg-SECRET", "lsd-SECRET", "proxy-pass-SECRET"]

    def setup_log(self, tmp, **kw):
        path = os.path.join(tmp, "pr_social_debug.log")
        prlog.setup_logging(log_file=path, **kw)
        return path

    def read_log(self, path):
        for h in prlog.get_logger().handlers:
            h.flush()
        with open(path, encoding="utf-8") as f:
            return f.read()

    def test_redact_text_all_secret_shapes(self):
        raw = ("sessionid=dummy-session-SECRET; csrftoken=dummy-csrf-SECRET "
               "token=dummy-token-SECRET door=dummy-door-SECRET "
               'fb_dtsg=dtsg-SECRET "lsd": "lsd-SECRET" '
               "Authorization: Bearer abc.def.ghi "
               "proxy http://user:proxy-pass-SECRET@127.0.0.1:8080 "
               "jwt " + dummy_jwt())
        out = prlog.redact_text(raw)
        for secret in self.SECRETS + [dummy_jwt()]:
            self.assertNotIn(secret, out)
        self.assertIn("sessionid=", out)  # context survives
        self.assertIn(prlog.REDACTED, out)

    def test_log_file_created_and_secrets_never_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.setup_log(tmp, debug=True)
            log = prlog.get_logger("follow")
            log.info("cookie sessionid=dummy-session-SECRET "
                     "csrftoken=dummy-csrf-SECRET token=dummy-token-SECRET")
            try:
                raise RuntimeError("boom door=dummy-door-SECRET")
            except RuntimeError:
                log.exception("gagal dummy")
            text = self.read_log(path)
            self.assertTrue(os.path.exists(path))
            for secret in self.SECRETS:
                self.assertNotIn(secret, text)
            self.assertIn("Traceback", text)
            self.assertIn("RuntimeError", text)
            self.assertIn("gagal dummy", text)

    def test_rotation_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.setup_log(tmp)
            handlers = [h for h in prlog.get_logger().handlers
                        if h.__class__.__name__ == "RotatingFileHandler"]
            self.assertEqual(len(handlers), 1)
            self.assertEqual(handlers[0].maxBytes, prlog.MAX_BYTES)
            self.assertEqual(handlers[0].backupCount, prlog.BACKUP_COUNT)

    def test_http_call_logs_and_redacts_snippet(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.setup_log(tmp, debug=True)
            FakeSession.handler = lambda m, u, kw: FakeResponse(
                500, text='{"sessionid":"dummy-session-SECRET","e":"x"}')
            session = FakeSession()
            r = prlog.http_call(prlog.get_logger("follow"), session,
                                "GET", "https://example.invalid/api/x"
                                "?sessionid=dummy-session-SECRET",
                                context="dummy")
            self.assertEqual(r.status_code, 500)
            text = self.read_log(path)
            self.assertIn("status=500", text)
            self.assertIn("example.invalid/api/x", text)
            self.assertNotIn("dummy-session-SECRET", text)

    def test_http_call_exception_traceback_and_reraise(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.setup_log(tmp)
            def boom(m, u, kw):
                raise ConnectionError("offline dummy")
            FakeSession.handler = boom
            with self.assertRaises(ConnectionError):
                prlog.http_call(prlog.get_logger("follow"), FakeSession(),
                                "POST", "https://example.invalid/y")
            text = self.read_log(path)
            self.assertIn("Traceback", text)
            self.assertIn("ConnectionError", text)

    def test_debug_flag_and_env_level(self):
        import argparse
        ap = argparse.ArgumentParser()
        prlog.add_logging_args(ap)
        args = ap.parse_args(["--debug", "--log-file", "x.log"])
        self.assertTrue(args.debug)
        self.assertEqual(args.log_file, "x.log")
        self.assertFalse(args.no_show_log_on_exit)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"PR_SOCIAL_LOG_LEVEL": "WARNING"}):
                self.setup_log(tmp)
            self.assertEqual(prlog.get_logger().level, 30)  # WARNING
            self.setup_log(tmp, debug=True)
            self.assertEqual(prlog.get_logger().level, 10)  # DEBUG

    def test_exit_dump_normal_no_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.setup_log(tmp)
            log = prlog.get_logger("tui")
            log.info("baris satu dummy")
            log.warning("baris dua sessionid=dummy-session-SECRET")
            out = io.StringIO()  # non-TTY stream
            self.assertTrue(prlog.print_session_log(stream=out))
            text = out.getvalue()
            self.assertIn("LOG SESI LENGKAP", text)
            self.assertIn("AKHIR LOG SESI", text)
            self.assertIn(path, text)
            self.assertIn("baris satu dummy", text)
            self.assertNotIn("dummy-session-SECRET", text)
            # Second dump: nothing new, no duplicate lines.
            out2 = io.StringIO()
            self.assertFalse(prlog.print_session_log(stream=out2))
            self.assertEqual(out2.getvalue(), "")
            log.info("baris tiga dummy")
            out3 = io.StringIO()
            self.assertTrue(prlog.print_session_log(stream=out3))
            self.assertIn("baris tiga dummy", out3.getvalue())
            self.assertNotIn("baris satu dummy", out3.getvalue())

    def test_exit_dump_opt_out_flag_and_env(self):
        import argparse
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.log")
            ap = argparse.ArgumentParser()
            prlog.add_logging_args(ap)
            args = ap.parse_args(["--no-show-log-on-exit",
                                  "--log-file", path])
            prlog.setup_from_args(args)
            prlog.get_logger("tui").info("tidak ditampilkan dummy")
            out = io.StringIO()
            self.assertFalse(prlog.maybe_show_session_log_on_exit(out))
            self.assertEqual(out.getvalue(), "")
            args = ap.parse_args(["--log-file", path])
            with mock.patch.dict(
                    os.environ, {"PR_SOCIAL_NO_SHOW_LOG_ON_EXIT": "1"}):
                prlog.setup_from_args(args)
            self.assertFalse(prlog.maybe_show_session_log_on_exit(
                io.StringIO()))

    def test_main_wrappers_dump_on_exit_keyboard_and_exception(self):
        # Normal exit, Ctrl+C and unhandled exception all dump the log.
        for mod, exc in ((follow, None), (tui, None),
                         (follow, KeyboardInterrupt),
                         (tui, RuntimeError)):
            with tempfile.TemporaryDirectory() as tmp:
                prlog.setup_logging(
                    log_file=os.path.join(tmp, "x.log"))
                prlog._show_log_on_exit = True
                def inner(exc=exc):
                    prlog.get_logger("tui").info("jejak sesi dummy")
                    if exc is not None:
                        raise exc("dummy stop")
                out = io.StringIO()
                with mock.patch.object(mod, "_main_inner", inner), \
                        contextlib.redirect_stdout(out):
                    if exc is None:
                        mod.main()
                    else:
                        with self.assertRaises(exc):
                            mod.main()
                self.assertIn("LOG SESI LENGKAP", out.getvalue())
                self.assertIn("jejak sesi dummy", out.getvalue())

    def test_cli_help_shows_logging_flags(self):
        for mod in (follow, tui):
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["prog", "--help"]), \
                    contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit):
                    mod.main()
            help_text = buf.getvalue()
            self.assertIn("--debug", help_text)
            self.assertIn("--log-file", help_text)
            self.assertIn("--no-show-log-on-exit", help_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
