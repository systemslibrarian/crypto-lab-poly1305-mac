P = 2**130 - 5
CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffff  # clamping: r = (first 16 key bytes) & CLAMP


def block_number(message: bytes) -> int:
    return int.from_bytes(message + b"\x01", "little")


def tag_number(tag: bytes) -> int:
    return int.from_bytes(tag, "little")


def make_tag(r: int, s: int, message: bytes) -> bytes:
    return ((block_number(message) * r % P + s) % 2**128).to_bytes(16, "little")


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    c1, t1 = block_number(info["message_1"]), tag_number(info["tag_1"])
    c2, t2 = block_number(info["message_2"]), tag_number(info["tag_2"])

    # Both tags contain the same s. Subtracting them removes s and leaves (c1 - c2) * r modulo P,
    # but not exactly. The sum (c * r) % P + s is smaller than 5 * 2**128, so "% 2**128" removed
    # 2**128 between 0 and 4 times from each tag. We cannot see how often.
    difference = t1 - t2

    # So the difference is wrong by -4 to 4 times 2**128. Try all nine cases.
    # Multiplying by the inverse divides by (c1 - c2) modulo P.
    inverse = pow(c1 - c2, -1, P)
    candidates = []
    for lost in range(-4, 5):
        r = (difference + lost * 2**128) * inverse % P
        # A real r is clamped: it has no 1 bit outside CLAMP. A random number
        # passes this test with a chance of only 1 in 2**24.
        if r & CLAMP == r:
            candidates.append(r)

    new_message = b"Pay Mallory $99"
    if not candidates:
        print("No r fits. The two messages were not signed with the same key.")
        return new_message, bytes(16)

    # When we know r, message 1 and its tag give s. Then we can make the tag of any new message.
    r = candidates[0]
    s = (t1 - c1 * r % P) % 2**128
    return new_message, make_tag(r, s, new_message)
