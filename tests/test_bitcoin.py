# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Bitcoin headers: real blocks for hashing and links, and small mined chains for Bitcoin's rules."""

import pytest

from grantstamp.bitcoin import (MAINNET, Chain, Header, HeaderError, Params, bits_to_target, links, retarget,
                                target_to_bits, work)

GENESIS = Header.from_hex(
    "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f61"
    "7fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")
BLOCK1 = Header.from_hex(
    "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee1467"
    "7ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299")
BLOCK2 = Header.from_hex(
    "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8"
    "bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61")


def test_real_blocks_hash_and_link_as_bitcoin_says():
    assert GENESIS.id == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    assert BLOCK1.id == "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
    assert BLOCK2.id == "000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd"
    assert (GENESIS.time, GENESIS.bits, GENESIS.nonce, GENESIS.version) == (1231006505, 0x1D00FFFF, 2083236893, 1)
    assert all(h.meets_target() for h in (GENESIS, BLOCK1, BLOCK2))
    links([GENESIS, BLOCK1, BLOCK2])
    with pytest.raises(HeaderError):
        links([GENESIS, BLOCK2])
    with pytest.raises(HeaderError):
        Header(GENESIS.raw[:79])


def test_targets_and_their_compact_form():
    assert bits_to_target(0x1D00FFFF) == MAINNET.pow_limit == 0xFFFF << 208
    for bits in (0x1D00FFFF, 0x1B0404CB, 0x17034219, 0x207FFFFF, 0x1D00D86A):
        assert target_to_bits(bits_to_target(bits)) == bits
    assert target_to_bits(0x80 << 200) == 0x1B008000                  # a top bit set moves one byte along
    with pytest.raises(HeaderError):
        bits_to_target(0x1D80FFFF)                                     # negative
    assert work(0x1D00FFFF) == (1 << 256) // ((0xFFFF << 208) + 1)


def test_retarget_follows_bitcoins_rule():
    week = 7 * 24 * 3600
    assert retarget(0x1D00FFFF, 0, 14 * 24 * 3600) == 0x1D00FFFF      # on time: unchanged
    assert retarget(0x1D00FFFF, 0, week) == target_to_bits((0xFFFF << 208) // 2)   # twice as fast: twice as hard
    assert retarget(0x1D00FFFF, 0, 10 ** 9) == 0x1D00FFFF             # slow: never easier than the limit
    assert retarget(0x1B0404CB, 0, 1) == target_to_bits(bits_to_target(0x1B0404CB) // 4)   # at most four times


# ---------------------------------------------------------------- small mined chains
EASY = Params(pow_limit=bits_to_target(0x207FFFFF), interval=8, timespan=80)


def mine(prev: Header | None, time: int, bits: int = 0x207FFFFF, tag: int = 0, valid: bool = True) -> Header:
    """A header after prev, with proof of work at bits. With valid=False, one that lacks it."""
    head = (4).to_bytes(4, "little") + (prev.hash if prev else bytes(32)) + tag.to_bytes(32, "little") + \
        time.to_bytes(4, "little") + bits.to_bytes(4, "little")
    for nonce in range(1 << 20):
        h = Header(head + nonce.to_bytes(4, "little"))
        if h.meets_target() == valid:
            return h
    raise AssertionError("no nonce found")


def grow(chain: Chain, start: Header, n: int, step: int = 10, tag: int = 0) -> list[Header]:
    out, prev = [], start
    for _ in range(n):
        height = chain.height(prev.hash) + 1
        if height % EASY.interval == 0:
            first = chain.ancestor(prev.hash, height - EASY.interval).header
            bits = retarget(prev.bits, first.time, prev.time, EASY)
        else:
            bits = prev.bits
        prev = mine(prev, prev.time + step, bits, tag)
        chain.add(prev)
        out.append(prev)
    return out


def test_a_chain_checks_links_work_difficulty_and_time():
    pin = mine(None, 1_000_000)
    chain = Chain(pin, 800, EASY)
    seven = grow(chain, pin, 7)                                         # heights 801 to 807
    assert chain.tip == seven[-1] and chain.height(seven[-1].hash) == 807
    at_boundary = retarget(seven[-1].bits, pin.time, seven[-1].time, EASY)
    assert at_boundary != 0x207FFFFF                                    # 70 seconds, not 80: harder
    with pytest.raises(HeaderError, match="difficulty"):
        chain.add(mine(seven[-1], seven[-1].time + 10, 0x207FFFFF))     # the old difficulty at a boundary
    eighth = mine(seven[-1], seven[-1].time + 10, at_boundary)
    assert chain.add(eighth) and not chain.add(eighth)                  # added once
    with pytest.raises(HeaderError, match="proof of work"):
        chain.add(mine(eighth, eighth.time + 10, at_boundary, valid=False))
    with pytest.raises(HeaderError, match="does not know"):
        chain.add(mine(mine(None, 5), 15))
    blocks = [pin, *seven, eighth, *grow(chain, eighth, 4)]           # 13 blocks: the last 11 have a median
    with pytest.raises(HeaderError, match="median"):
        chain.add(mine(blocks[-1], blocks[-6].time, blocks[-1].bits))   # not later than the median of 11
    more = blocks[-1:]
    with pytest.raises(HeaderError, match="two hours"):
        chain.add(mine(more[-1], more[-1].time + 3 * 3600, more[-1].bits), now=more[-1].time)
    import time
    with pytest.raises(HeaderError, match="two hours"):                # with no clock given, this machine's
        chain.add(mine(more[-1], int(time.time()) + 3 * 3600, more[-1].bits))


def test_the_tip_is_the_branch_with_the_most_work():
    pin = mine(None, 2_000_000)
    chain = Chain(pin, 1600, EASY)
    base = grow(chain, pin, 3)
    a = grow(chain, base[-1], 2, tag=1)
    b = grow(chain, base[-1], 3, tag=2)
    assert chain.tip == b[-1]
    assert chain.since(base[-1].hash) == b
    links([base[-1], *chain.since(base[-1].hash)])
    assert chain.fork_point(a[-1].hash) == base[-1]                    # a beacon named a's end, then b won
    assert chain.since(a[-1].hash) == b                                # the next beacon starts where they part
    longer = grow(chain, a[-1], 2, tag=1)                               # branch a overtakes b
    assert chain.tip == longer[-1] and chain.since(base[-1].hash) == [*a, *longer]
    assert chain.since(b[-1].hash) == [*a, *longer] and chain.since(a[-1].hash) == longer
    with pytest.raises(HeaderError, match="not known"):
        chain.since(b"\0" * 32)
    tie = grow(chain, b[-1], 1, tag=3)                                  # b draws level: the first one seen stays
    assert chain.tip == longer[-1] and tie


def test_the_pin_must_start_a_window_and_carry_its_work():
    with pytest.raises(HeaderError, match="window"):
        Chain(mine(None, 1), 801, EASY)
    with pytest.raises(HeaderError, match="proof of work"):
        Chain(mine(None, 1, valid=False), 800, EASY)


# ---------------------------------------------------------------- sources, the pin and beacons
BLOCK_977769 = {"id": "00000000000000000001522c6592c5452d29e241a5aa4c8c97ca3a687470f40f", "height": 977769,
                "version": 778174464, "timestamp": 1795760245, "bits": 386003107, "nonce": 1414337156,
                "merkle_root": "52a1927f726991c4bbb35fc8c5376064586b959bd6556968677ce738b1ad46b4",
                "previousblockhash": "00000000000000000000d1ecb55992e5a40d8a24cd832b6e6ecd5e96feee5645"}


def test_the_pinned_block_is_real_and_starts_a_window():
    from grantstamp.bitcoin import PIN_HEADER, PIN_HEIGHT, PIN_ID
    pin = Header.from_hex(PIN_HEADER)
    assert pin.id == PIN_ID and pin.meets_target() and PIN_HEIGHT % MAINNET.interval == 0
    Chain(pin, PIN_HEIGHT)


def test_a_header_is_rebuilt_from_what_an_esplora_server_lists():
    import httpx
    from grantstamp.bitcoin import Esplora, header_from_esplora
    h = header_from_esplora(BLOCK_977769)
    assert h.id == BLOCK_977769["id"] and h.meets_target() and h.bits == 386003107
    with pytest.raises(HeaderError, match="does not hash"):
        header_from_esplora({**BLOCK_977769, "nonce": 1})
    with pytest.raises(HeaderError, match="cannot be read"):
        header_from_esplora({**BLOCK_977769, "merkle_root": "zz"})

    def answer(request):
        if request.url.path == "/api/blocks/tip/height":
            return httpx.Response(200, text="977769\n")
        assert request.url.path == "/api/blocks/977769"
        return httpx.Response(200, json=[BLOCK_977769])
    src = Esplora("https://example.test/api/", httpx.Client(transport=httpx.MockTransport(answer)))
    assert src.tip_height() == 977769 and src.page(977769) == [(977769, h)]


def test_following_a_source_checks_heights_and_starts_a_page_below_the_tip():
    from grantstamp.bitcoin import beacon_payload, check_beacon, follow
    pin = mine(None, 3_000_000)
    miner = Chain(pin, 2400, EASY)
    blocks = {2400: pin, **{miner.height(h.hash): h for h in grow(miner, pin, 25)}}

    class Src:
        asked = []

        def tip_height(self):
            return max(blocks)

        def page(self, height):
            self.asked.append(height)
            return [(n, blocks[n]) for n in range(height - 9, height + 1) if n in blocks]
    chain = Chain(pin, 2400, EASY)
    assert follow(chain, Src()) == 25 and chain.tip == blocks[2425]
    Src.asked.clear()
    assert follow(chain, Src()) == 0 and Src.asked == [2425]          # one page of overlap, nothing new
    first = beacon_payload(chain, None)
    assert check_beacon(first)[0] == pin and first["height"] == 2425 and len(first["headers"]) == 26
    assert check_beacon(beacon_payload(chain, None, first=5)) == [blocks[n] for n in range(2421, 2426)]
    more = {miner.height(h.hash): h for h in grow(miner, blocks[2425], 2)}
    blocks.update(more)
    follow(chain, Src())
    nxt = beacon_payload(chain, blocks[2425].hash)
    assert check_beacon(nxt) == [more[2426], more[2427]]
    with pytest.raises(HeaderError, match="end at the block"):
        check_beacon({**nxt, "tip": first["tip"]})
    with pytest.raises(HeaderError, match="does not follow"):
        check_beacon({**nxt, "headers": nxt["headers"][::-1], "tip": more[2426].id})


def test_a_source_that_trickles_or_floods_is_cut_off():
    import time as clock
    import httpx
    from grantstamp.bitcoin import Esplora

    class Slow(httpx.SyncByteStream):
        def __iter__(self):
            for b in b"977769":
                clock.sleep(0.05)
                yield bytes([b])
    slow = Esplora("https://x.test/api", httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, stream=Slow()))), seconds=0.1)
    with pytest.raises(HeaderError, match="took more than"):
        slow.tip_height()
    big = Esplora("https://x.test/api", httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=b"1" * 2000))), limit=1000)
    with pytest.raises(HeaderError, match="more than 1000 bytes"):
        big.tip_height()
    many = Esplora("https://x.test/api", httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json=[BLOCK_977769] * 51))))
    with pytest.raises(HeaderError, match="list of blocks"):
        many.page(977769)


def test_the_tip_is_kept_up_to_date_as_headers_arrive():
    pin = mine(None, 4_000_000)
    chain = Chain(pin, 3200, EASY)
    base = grow(chain, pin, 2)
    a = grow(chain, base[-1], 2, tag=1)
    twin = chain.copy()
    b = grow(chain, base[-1], 3, tag=2)
    assert chain.tip == b[-1] and twin.tip == a[-1]                    # a copy keeps its own tip
    assert chain.tip == max((k.header for k in chain._known.values()), key=lambda h: chain._known[h.hash].chain_work)


def test_feeding_hands_a_registry_the_headers_it_lacks_in_order(monkeypatch):
    import json as js
    import httpx
    from grantstamp import bitcoin as b
    pin = mine(None, 5_000_000)
    miner = Chain(pin, 4000, EASY)
    blocks = {4000: pin, **{miner.height(h.hash): h for h in grow(miner, pin, 30)}}

    def esplora(block_height, h):
        return {"id": h.id, "height": block_height, "version": h.version, "timestamp": h.time, "bits": h.bits,
                "nonce": h.nonce, "merkle_root": h.merkle_root[::-1].hex(), "previousblockhash": h.prev[::-1].hex()}
    posted = []

    def answer(request):
        host, path = request.url.host, request.url.path
        if host == "registry.test" and path == "/v1/bitcoin/beacons":
            return httpx.Response(200, json={"beacons": [], "bitcoin": {"tip": {"height": 4012}}})
        if host == "registry.test" and path == "/v1/bitcoin/headers":
            sent = js.loads(request.content)["headers"]
            posted.append(sent)
            return httpx.Response(200, json={"added": len(sent), "rejected": 0, "tip": {"height": 4030}})
        if host == "down.test":
            raise httpx.ConnectError("no route")
        if path == "/api/blocks/tip/height":
            return httpx.Response(200, text="4030")
        top = int(path.rsplit("/", 1)[1])
        return httpx.Response(200, json=[esplora(n, blocks[n]) for n in range(top, top - 10, -1) if n in blocks])
    monkeypatch.setattr(b, "PIN_HEIGHT", 4000)
    monkeypatch.setattr(b, "MAX_FEED", 8)                          # small batches, to see them split
    http = httpx.Client(transport=httpx.MockTransport(answer))
    said = b.feed("https://registry.test", http, ("https://down.test/api", "https://esplora.test/api"))
    sent = [h for batch in posted for h in batch]
    assert sent == [blocks[n].raw.hex() for n in range(4003, 4031)]  # from one page below its tip, lowest first
    assert all(len(batch) <= 8 for batch in posted) and len(posted) == 4
    assert said["added"] == 28 and said["sent"] == 28 and said["tip"] == {"height": 4030}
    assert list(said["failed"]) == ["https://down.test/api"]       # one source down does not stop the other
