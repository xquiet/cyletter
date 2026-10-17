# SPDX-License-Identifier: GPL-3.0-or-later
"""Passphrase to archive key derivation (Argon2id)."""

from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw

KEY_BYTES = 32
SALT_BYTES = 16


@dataclass(frozen=True)
class KdfParams:
    time_cost: int
    memory_kib: int
    parallelism: int


# Profiles are append-only: an archive is opened by trying known profiles, so
# old archives stay readable when the default changes.
KDF_PROFILES = {
    1: KdfParams(time_cost=3, memory_kib=64 * 1024, parallelism=4),
}
DEFAULT_PROFILE = 1


def derive_key(passphrase: str, salt: bytes, params: KdfParams) -> bytes:
    if len(salt) != SALT_BYTES:
        raise ValueError("salt must be %d bytes" % SALT_BYTES)
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=KEY_BYTES,
        type=Type.ID,
    )
