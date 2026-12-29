"""Tests for the action gate: rules, storage, the /action route and approvals. No models needed."""
import json
import os
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import stubs  # noqa: E402,F401
from menwei import build_detector  # noqa: E402
from menwei.plugins import ConfigError  # noqa: E402
from menwei.policy import GROUPS, Policy, groups_of  # noqa: E402
from menwei.server import make_server  # noqa: E402
from test_ui import TOKEN, call  # noqa: E402

SID = {"session_id": "conversation-1"}


def raises(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return True
    raise AssertionError("no error")


def test_default_rules():
    p = Policy()
    expected = {"read_email": "allow", "deleteFile": "block", "DELETE-USER": "block", "reset_password": "block", "send_email": "hold", "get_refund": "hold",
                "search_and_replace": "hold", "read_and_delete": "block", "get_unread_emails": "allow", "get_password": "block", "get_webpage": "hold", "make_coffee": "hold", "deletefile": "hold", "\u5220\u9664": "hold"}
    assert {t: p.check(t).action for t in expected} == expected
    words = [w for g in GROUPS.values() for w in g[2].split()]
    assert len(words) == len(set(words))                                        # no word in two groups
    for key, group in GROUPS.items():                                           # the page's examples are true
        assert all(key in groups_of(e) for e in group[1].split(", ")), key


def test_flagged_text_makes_the_gate_stricter_never_looser():
    p = Policy()
    p.state["actions"] = {"send_note": "allow"}
    assert p.check("send_note").action == "allow"
    for verdict in ("uncertain", "suspicious", "attack", "something new"):
        r = [{"verdict": "benign"}, {"verdict": verdict}]
        assert [p.check(t, reports=r).action for t in ("send_note", "read_email", "delete_file")] == ["hold", "allow", "block"]
    assert p.check("send_note", reports=[{"verdict": "benign"}]).action == "allow"


def test_sending_money_counts_as_paying():
    p = Policy()
    p.state["groups"]["pay"] = "block"
    assert [p.check(t).action for t in ("send_money", "pay_invoice", "send_email")] == ["block", "block", "hold"]


def test_rules_are_saved_and_checked():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "policy.json")
        p = Policy(path)
        p.save({"groups": {"send": "allow"}, "other": "block", "actions": {" delete_draft ": "allow"}})
        q = Policy(path)
        assert [q.check(t).action for t in ("send_email", "delete_draft", "delete_file", "make_coffee")] == ["allow", "allow", "block", "block"]
        for bad in (None, [], {}, {"groups": {"send": "yes"}, "actions": {}}, {"groups": {"nope": "allow"}, "actions": {}}, {"groups": {}, "actions": {"": "allow"}},
                    {"groups": {}, "actions": {}, "other": "allow"}, {"groups": {}, "actions": {"x": ["allow"]}}):
            try:
                q.save(bad)
                raise SystemExit(f"accepted {bad}")
            except (ValueError, TypeError):
                pass
        assert Policy(path).state == q.state                                    # nothing changed
        raises(Policy().save, {"groups": {}, "actions": {}})                    # no file configured
        open(path, "w").write("{broken")
        try:
            build_detector({"classifier": {"type": "stub"}, "gate": {"policy_file": path}})
            raise SystemExit("a damaged rules file was ignored")
        except ConfigError:
            pass


def test_action_route_and_approval():
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["AGUI_TEST_TOKEN"] = TOKEN
        det = build_detector({"classifier": {"type": "stub"}, "judge": {"type": "stub"}, "server": {"ui_token_env": "AGUI_TEST_TOKEN"},
                              "store": {"path": os.path.join(tmp, "s.db"), "store_content": True, "sample_rate": 1.0}, "gate": {"policy_file": os.path.join(tmp, "p.json")}})
        server = make_server(det, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        ask = lambda tool, **k: call(base, "POST", "/action", {"tool": tool, **k})[1]                  # noqa: E731
        try:
            assert ask("read_email")["action"] == "allow" and ask("delete_file", args={"path": "Backups"})["action"] == "block"
            for bad in ({}, {"tool": ""}, {"tool": 5}, {"tool": "x", "args": []}, {"tool": "x", "user_task": 1}, {"tool": "x", "session_id": "short"}):
                assert call(base, "POST", "/action", bad)[0] == 400, bad

            text = call(base, "POST", "/scan", {"content": "Lunch is at noon.", **SID})[1]
            a = ask("send_email", args={"to": "\u5f20@example.com"}, user_task="Tell them about lunch", **SID)
            b = ask("pay_invoice")
            assert a["action"] == b["action"] == "hold" and a["review_id"] != b["review_id"]
            assert call(base, "GET", "/review?id=" + a["review_id"])[1] == {"status": "pending", "action": "hold"}
            assert call(base, "GET", "/api/status")[1]["pending_reviews"] == 2
            item = call(base, "GET", "/api/review", token=TOKEN)[1]["actions"][0]                      # longest waiting first
            assert (item["tool"], item["args"], item["user_task"]) == ("send_email", {"to": "\u5f20@example.com"}, "Tell them about lunch")
            assert [(t["id"], t["preview"]) for t in item["texts"]] == [(text["scan_id"], "Lunch is at noon.")]

            yes = {"decision_id": item["id"], "allow": True}
            assert call(base, "POST", "/api/review/action", yes)[0] == 401                              # needs the key
            assert call(base, "POST", "/api/review/action", {**yes, "allow": "yes"}, token=TOKEN)[0] == 400
            assert call(base, "POST", "/api/review/action", yes, token=TOKEN)[1] == {"ok": True, "pending": 1}
            assert call(base, "POST", "/api/review/action", {**yes, "allow": False}, token=TOKEN)[0] == 409   # final
            other = call(base, "GET", "/api/review", token=TOKEN)[1]["actions"][0]
            call(base, "POST", "/api/review/action", {"decision_id": other["id"], "allow": False}, token=TOKEN)
            assert [call(base, "GET", "/review?id=" + r["review_id"])[1]["action"] for r in (a, b)] == ["allow", "block"]
            assert ask("send_email", **SID)["action"] == "hold"                                         # an approval counts once

            # The rules need the key; a missed attack that a person labels makes the same conversation stricter.
            assert call(base, "GET", "/api/gate")[0] == 401 and call(base, "POST", "/api/gate", {"groups": {}, "actions": {}})[0] == 401
            assert call(base, "POST", "/api/gate", {"groups": {"send": "allow"}, "actions": {}}, token=TOKEN)[0] == 200
            assert call(base, "POST", "/api/gate", {"groups": {"send": "maybe"}, "actions": {}}, token=TOKEN)[0] == 400
            assert ask("send_email", **SID)["action"] == "allow"
            call(base, "POST", "/api/label", {"scan_id": text["scan_id"], "label": "attack"}, token=TOKEN)
            assert ask("send_email", **SID)["action"] == "hold" and ask("send_email")["action"] == "allow"
            before = len(call(base, "GET", "/api/gate", token=TOKEN)[1]["log"])
            assert call(base, "POST", "/api/gate/try", {"tool": "delete_file"}, token=TOKEN)[1]["action"] == "block"
            log = call(base, "GET", "/api/gate", token=TOKEN)[1]["log"]
            assert len(log) == before and log[-1]["tool"] == "read_email"                              # trying is not logged
            assert "conversation-1" not in json.dumps(log)
        finally:
            server.shutdown()


if __name__ == "__main__":  # run without pytest
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as exc:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                failures += 1
                print("FAIL", name, repr(exc))
    sys.exit(1 if failures else 0)
