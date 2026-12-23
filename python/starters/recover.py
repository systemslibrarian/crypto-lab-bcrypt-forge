def recover(oracle) -> bytes:
    info = oracle.info(None)          # free: a dict with the facts of this game
    record = info["record"]           # the stolen record that your answer must match
    words = info["wordlist"]          # 229 common passwords; the password is one of them
    cost = info["units_per_guess"]    # work units that one oracle.hash call uses
    budget = info["budget"]           # 1000 work units for the whole game
    print(info["scheme"], record, cost, budget)

    # oracle.hash(word) hashes one word exactly like the record (same salt, same cost).
    # A call that would go over the budget ends the game with an error.
    # TODO: use oracle.hash to find the word that gives the record, within the budget.

    guess = words[0]
    return guess.encode("utf-8")      # your answer: the password as UTF-8 bytes
