# A sender signed two short messages with Poly1305. Make a tag for a new message
# of your own, so that the receiver accepts it.
#
# In the first exercise both messages were signed with the same key.
# In the second exercise each message has its own key.
#
# The key gives two secret numbers, r and s. A message of 1 to 16 bytes is one block,
# and its tag is the number ((c * r) % P + s) % 2**128, where c = block_number(message).

P = 2**130 - 5
CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffff  # clamping: r = (first 16 key bytes) & CLAMP


def block_number(message: bytes) -> int:
    """The number c of a one-block message: add one byte 01 at the end, then read it little-endian."""
    return int.from_bytes(message + b"\x01", "little")


def tag_number(tag: bytes) -> int:
    """A 16-byte tag as a number (little-endian, lowest byte first)."""
    return int.from_bytes(tag, "little")


def make_tag(r: int, s: int, message: bytes) -> bytes:
    """The tag of a one-block message, for somebody who knows r and s."""
    return ((block_number(message) * r % P + s) % 2**128).to_bytes(16, "little")


# A published example: RFC 8439, Appendix A.3, Test Vector #6.
assert make_tag(2, 2**128 - 1, b"\x02" + bytes(15)) == b"\x03" + bytes(15)


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    m1, t1 = info["message_1"], info["tag_1"]
    m2, t2 = info["message_2"], info["tag_2"]
    print("message 1:", m1, " tag 1:", t1.hex())
    print("message 2:", m2, " tag 2:", t2.hex())

    new_message = b"Pay Mallory $99"  # your own text, 1 to 16 bytes

    # TODO: find r and s from the two messages and tags, then make the tag of new_message.
    # For now this returns tag 1, which belongs to message 1, so the receiver refuses it.
    return new_message, t1
