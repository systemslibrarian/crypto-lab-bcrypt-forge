"""Public constructor for the native Challenge game."""

from labkit.game import CrackGame, fixture_hash


def create_game(mode="md5"):
    return CrackGame(mode)


__all__ = ["create_game", "fixture_hash"]
