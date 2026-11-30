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
