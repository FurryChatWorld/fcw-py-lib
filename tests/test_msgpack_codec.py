from fcw_py_pip.msgpack_codec import BYTES_MARKER, custom_pack_b, custom_unpack_b, pack_bytes


def test_pack_bytes_as_hex():
    assert pack_bytes(b"\x01\x02", as_msgpack=False) == "0102"


def test_pack_bytes_as_msgpack_marker():
    assert pack_bytes(b"\x01\x02", as_msgpack=True) == {BYTES_MARKER: "AQI="}


def test_custom_pack_and_unpack_bytes():
    payload = {"data": b"\x00\xff", "items": [b"\x01"]}
    packed = custom_pack_b(payload)
    unpacked = custom_unpack_b(packed)

    assert unpacked["data"] == {BYTES_MARKER: "AP8="}
    assert unpacked["items"][0] == {BYTES_MARKER: "AQ=="}
