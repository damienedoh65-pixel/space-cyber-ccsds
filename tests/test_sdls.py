"""Tests unitaires du protocole : toute la logique de sécurité, sans réseau."""

import os
import random
import struct

import pytest

from relay import cosmic_interference, flip_bit
from sdls import (
    COMMAND_SEQUENCE,
    FRAME_LEN,
    HEADER_FMT,
    InsecureReceiver,
    SecureReceiver,
    Verdict,
    build_frame,
    build_insecure_frame,
    generate_key_file,
    load_key,
)


@pytest.fixture
def key():
    return os.urandom(32)


@pytest.fixture
def rx(key):
    return SecureReceiver(key)


# ----------------------------------------------------------------- nominal
def test_frame_has_fixed_length(key):
    assert len(build_frame(key, 1, "ORIENT_CAMERA")) == FRAME_LEN == 71


def test_nominal_sequence_is_accepted_in_order(key, rx):
    for seq, cmd in enumerate(COMMAND_SEQUENCE, start=1):
        r = rx.process(build_frame(key, seq, cmd))
        assert (r.verdict, r.seq, r.command) == (Verdict.ACCEPTED, seq, cmd)


def test_command_is_not_visible_in_clear(key):
    frame = build_frame(key, 1, "FIRE_THRUSTER")
    assert b"FIRE_THRUSTER" not in frame


def test_same_command_twice_gives_different_ciphertexts(key):
    a, b = build_frame(key, 1, "FIRE_THRUSTER"), build_frame(key, 1, "FIRE_THRUSTER")
    assert a != b  # nonce aléatoire


# ------------------------------------------------------------------ rejeu
def test_exact_replay_is_blocked(key, rx):
    frame = build_frame(key, 1, "FIRE_THRUSTER")
    assert rx.process(frame).verdict is Verdict.ACCEPTED
    assert rx.process(frame).verdict is Verdict.REPLAY


def test_older_sequence_is_blocked_even_if_authentic(key, rx):
    assert rx.process(build_frame(key, 5, "ORIENT_CAMERA")).verdict is Verdict.ACCEPTED
    for seq in (1, 4, 5):
        assert rx.process(build_frame(key, seq, "ORIENT_CAMERA")).verdict is Verdict.REPLAY


def test_gaps_in_sequence_are_tolerated(key, rx):
    """Une liaison radio perd des trames : seq 1 puis 7 doit passer."""
    assert rx.process(build_frame(key, 1, "ORIENT_CAMERA")).verdict is Verdict.ACCEPTED
    assert rx.process(build_frame(key, 7, "DOWNLOAD_DATA")).verdict is Verdict.ACCEPTED


# -------------------------------------------------------------- intégrité
def test_every_single_bit_flip_is_rejected(key):
    """Aucune inversion d'un bit, où qu'elle tombe dans la trame, ne doit être acceptée."""
    frame = build_frame(key, 3, "FIRE_THRUSTER")
    for bit in range(FRAME_LEN * 8):
        rx = SecureReceiver(key)
        r = rx.process(flip_bit(frame, bit))
        assert r.verdict is not Verdict.ACCEPTED, f"bit {bit} accepté !"
        assert rx.last_seq == 0, f"bit {bit} a fait avancer le compteur"


def test_header_bits_are_authenticated(key, rx):
    """Falsifier le numéro de séquence en clair (pour passer l'anti-rejeu) est détecté."""
    frame = bytearray(build_frame(key, 1, "FIRE_THRUSTER"))
    struct.pack_into("!Q", frame, 3, 2**40)  # seq gonflé
    assert rx.process(bytes(frame)).verdict is Verdict.INTEGRITY


def test_wrong_key_is_rejected(key, rx):
    assert rx.process(build_frame(os.urandom(32), 1, "FIRE_THRUSTER")).verdict is Verdict.INTEGRITY


def test_forged_high_sequence_does_not_advance_counter(key, rx):
    rx.process(build_frame(os.urandom(32), 10**9, "FIRE_THRUSTER"))
    assert rx.last_seq == 0
    assert rx.process(build_frame(key, 1, "ORIENT_CAMERA")).verdict is Verdict.ACCEPTED


def test_corruption_then_clean_retransmission_with_same_seq(key, rx):
    """Une trame bruitée ne consomme pas son numéro : la retransmission propre passe."""
    frame = build_frame(key, 1, "DOWNLOAD_DATA")
    noisy, _ = cosmic_interference(frame, random.Random(1))
    assert rx.process(noisy).verdict in (Verdict.INTEGRITY, Verdict.MALFORMED)
    assert rx.process(frame).verdict is Verdict.ACCEPTED


# --------------------------------------------------------------- robustesse
@pytest.mark.parametrize("size", [0, 1, 10, FRAME_LEN - 1, FRAME_LEN + 1, 1500, 4096])
def test_wrong_sizes_are_malformed(rx, size):
    assert rx.process(os.urandom(size)).verdict is Verdict.MALFORMED


def test_fuzz_never_raises(key):
    rx = SecureReceiver(key)
    rng = random.Random(0)
    for _ in range(3000):
        rx.process(rng.randbytes(rng.choice([0, 5, FRAME_LEN, FRAME_LEN, 200])))
    assert rx.stats[Verdict.ACCEPTED] == 0


def test_wrong_version_and_spi_are_malformed(key, rx):
    frame = build_frame(key, 1, "ORIENT_CAMERA")
    bad_version = bytes([9]) + frame[1:]
    assert rx.process(bad_version).verdict is Verdict.MALFORMED
    assert SecureReceiver(key, spi=2).process(frame).verdict is Verdict.MALFORMED


def test_authentic_but_unknown_command_is_refused(key, rx):
    r = rx.process(build_frame(key, 1, "SELF_DESTRUCT"))
    assert r.verdict is Verdict.UNKNOWN_COMMAND and r.command == "SELF_DESTRUCT"


def test_receiver_stats(key, rx):
    f = build_frame(key, 1, "ORIENT_CAMERA")
    rx.process(f), rx.process(f), rx.process(b"junk")
    assert dict(rx.stats) == {Verdict.ACCEPTED: 1, Verdict.REPLAY: 1, Verdict.MALFORMED: 1}


# ----------------------------------------------------------- validations API
@pytest.mark.parametrize("seq", [0, -1, 2**64])
def test_build_frame_rejects_bad_seq(key, seq):
    with pytest.raises(ValueError):
        build_frame(key, seq, "ORIENT_CAMERA")


@pytest.mark.parametrize("cmd", ["", "X" * 33, "É", "A\x00B"])
def test_build_frame_rejects_bad_command(key, cmd):
    with pytest.raises(ValueError):
        build_frame(key, 1, cmd)


def test_header_format_is_network_order(key):
    frame = build_frame(key, 258, "ORIENT_CAMERA")
    assert struct.unpack(HEADER_FMT, frame[:11]) == (1, 1, 258)


# ------------------------------------------------------ satellite vulnérable
def test_insecure_receiver_is_vulnerable_to_replay_and_forgery():
    rx = InsecureReceiver()
    frame = build_insecure_frame("FIRE_THRUSTER")
    assert rx.process(frame).verdict is Verdict.ACCEPTED
    assert rx.process(frame).verdict is Verdict.ACCEPTED  # rejeu accepté : c'est LA faille
    assert rx.process(b"FIRE_THRUSTER").verdict is Verdict.ACCEPTED  # forgerie triviale


# ------------------------------------------------------------------ clés
def test_key_file_roundtrip(tmp_path):
    path = generate_key_file(tmp_path / "k.key")
    assert len(load_key(path)) == 32
    with pytest.raises(FileExistsError):
        generate_key_file(path)
    assert load_key(generate_key_file(path, overwrite=True)) != b""


def test_load_key_rejects_garbage(tmp_path):
    bad = tmp_path / "bad.key"
    bad.write_text("pas-de-l-hexa")
    with pytest.raises(SystemExit):
        load_key(bad)
    bad.write_text("ab" * 16)  # 16 octets seulement
    with pytest.raises(SystemExit):
        load_key(bad)


# ------------------------------------------------------------------ relais
def test_flip_bit_changes_exactly_one_bit():
    data = bytes(range(32))
    for bit in (0, 7, 8, 255):
        out = flip_bit(data, bit)
        diff = sum(bin(a ^ b).count("1") for a, b in zip(data, out))
        assert diff == 1
    with pytest.raises(IndexError):
        flip_bit(data, 256)
