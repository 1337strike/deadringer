from deadringer.ops import view_profile


def _ep(events, objects, dirs, sizes=None):
    e = {"events": events, "objects": objects, "dirs": dirs}
    if sizes is not None:
        e["sizes"] = sizes
    return e


def test_no_sizes_no_byte_features():
    f = view_profile(_ep(["l:file_read", "l:socket_sendmsg"], [1, 2], ["user", ""]))
    assert not any(k.endswith("bytes") or "bytes:" in k for k in f)


def test_sent_bytes_are_matched_against_earlier_reads():
    ev = ["l:file_read", "l:file_read", "l:socket_sendmsg", "l:socket_sendmsg", "l:file_write"]
    f = view_profile(_ep(ev, [1, 1, 2, 2, 3], ["user", "user", "", "", "scratch"], [4096, 1000, 3000, 5000, 7]))
    assert f["readbytes:user"] == 5096
    assert f["wrotebytes:scratch"] == 7
    assert f["sentbytes"] == 8000
    assert f["flowbytes:user"] == 5096  # 3000 with the first send, the 2096 left with the second


def test_files_outside_the_classes_do_not_count():
    f = view_profile(_ep(["l:file_read", "l:socket_sendmsg"], [1, 2], ["other", ""], [100, 100]))
    assert "readbytes:other" not in f and "flowbytes:other" not in f and f["sentbytes"] == 100
