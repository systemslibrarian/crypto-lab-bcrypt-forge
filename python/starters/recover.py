def recover(oracle) -> bytes:
    info = oracle.info(None)
    # TODO: search within info["budget"] modeled work units.
    candidate = info["wordlist"][0]
    _ = oracle.hash(candidate)
    return candidate.encode("utf-8")
