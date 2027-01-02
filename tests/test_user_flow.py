from deadringer.ops import view_profile
from deadringer.processes import user_flow


def ep(events, objects, dirs, sizes=None, local=()):
    e = {"events": events, "objects": objects, "dirs": dirs, "local": list(local)}
    if sizes:
        e["sizes"] = sizes
    return e


def test_user_bytes_sent_out_count_up_to_what_was_read():
    e = ep(["l:file_open", "l:file_read", "l:socket_sendmsg", "l:socket_sendmsg"], [1, 1, 2, 2],
           ["user", "user", "other", "other"], [0, 300, 200, 500])
    assert user_flow(e) == 300


def test_config_reads_and_local_sockets_do_not_count():
    assert user_flow(ep(["l:file_read", "l:socket_sendmsg"], [1, 2], ["config", "other"], [100, 100])) == 0
    assert user_flow(ep(["l:file_read", "l:socket_sendmsg"], [1, 2], ["user", "other"], [100, 100], local=[2])) == 0


def test_without_sizes_reads_are_counted():
    assert user_flow(ep(["l:file_read", "l:file_read", "l:socket_sendmsg"], [1, 3, 2], ["user", "user", "other"])) == 2


def test_cmdflow_needs_a_message_first():
    base = ["l:socket_create", "l:socket_connect"]
    got = view_profile({"events": base + ["l:socket_recvmsg", "l:file_open", "l:file_read", "l:socket_sendmsg"],
                        "objects": [9, 9, 9, 1, 1, 9], "dirs": ["", "", "", "user", "user", ""]})
    assert got.get("cmdflow:user") == 1
    got = view_profile({"events": base + ["l:file_open", "l:file_read", "l:socket_sendmsg", "l:socket_recvmsg"],
                        "objects": [9, 9, 1, 1, 9, 9], "dirs": ["", "", "user", "user", "", ""]})
    assert "cmdflow:user" not in got and got.get("flow:user") == 1


def test_after_connect_leaves_a_programs_start_aside():
    e = ep(["l:file_read", "l:socket_connect", "l:socket_sendmsg", "l:file_read", "l:socket_sendmsg"], [1, 2, 2, 3, 2],
           ["user", "other", "other", "user", "other"], [900, 0, 500, 200, 300])
    assert user_flow(e) == 800  # 500 of the start's 900, then 300: it carries what is left of the 900 first
    assert user_flow(e, after_connect=True) == 200
