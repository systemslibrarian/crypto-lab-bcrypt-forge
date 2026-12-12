def recover(oracle) -> bytes:
    info = oracle.info(None)
    spent = 0
    for word in info["wordlist"]:
        if spent + info["units_per_guess"] > info["budget"]:
            break
        spent += info["units_per_guess"]
        if oracle.hash(word) == info["record"]:
            return word.encode("utf-8")
    return info["wordlist"][0].encode("utf-8")
