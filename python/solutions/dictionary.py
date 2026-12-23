def recover(oracle) -> bytes:
    info = oracle.info(None)
    spent = 0
    # All words are equally likely, so try them in list order.
    for word in info["wordlist"]:
        # Stop before a guess that would go over the budget.
        if spent + info["units_per_guess"] > info["budget"]:
            break
        spent += info["units_per_guess"]
        # Same salt and cost as the record: a match is the password.
        if oracle.hash(word) == info["record"]:
            return word.encode("utf-8")
    # The budget is used up: the first word is now only a guess.
    return info["wordlist"][0].encode("utf-8")
