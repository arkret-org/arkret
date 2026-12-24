"""Ordered replication reference traces. IDs stand for frozen single-item bytes."""


def select_batch(items, status):
    batch = []
    paused = set()
    for item, stream, *basis in items:
        if item in status or stream in paused:
            continue
        if True in basis:
            batch.append(item)
        elif None in basis:
            paused.add(stream)
        else:
            status[item] = "cancelled_authority_lost"
    return batch


def confirm(requests, status, label, outcomes):
    batch = requests.pop(label, [])
    if len(batch) == len(outcomes):
        for item, outcome in zip(batch, outcomes, strict=True):
            if outcome in ("stored", "duplicate"):
                status.setdefault(item, "delivered")


def trace(steps):
    """One station pair, stream and generation per receiver trace; positions identify commits."""
    opens, seals, first, status, requests = {}, {}, {}, {}, {}
    phases = []
    head = None
    invalidated = set()
    welcome = {}
    frozen = False
    bindings = {}
    controllers, joined, departures, anchors, generations = {}, {}, {}, {}, {}

    def close(who, boundary):
        if opens.get(who, -1) < boundary:
            opens.pop(who, None)
            invalidated.add(who)
        for agent, (owner, generation) in controllers.items():
            if owner == who and generation < boundary and agent in opens:
                seals[agent] = max(seals.get(agent, -1), boundary)
                opens.pop(agent)
                invalidated.add(agent)

    for op, *args in steps:
        if op == "open":
            who, pos, *controller = args
            if frozen or pos <= max(seals.get(who, -1), generations.get(who, -1)):
                continue
            if controller:
                owner, generation = controller
                if generations.get(owner) != generation or generation <= seals.get(owner, -1):
                    continue
                controllers[who] = (owner, generation)
            if who in generations:
                close(who, pos)
                if set(anchors) == {who}:
                    head = None
                    anchors.clear()
            generations[who] = pos
            opens[who] = pos
            invalidated.discard(who)
        elif op == "membership":
            who, pos, state = args
            if state == "join":
                if who in joined:
                    raise ValueError("duplicate live join")
                joined[who] = pos
                departures.pop(who, None)
            elif who in joined and state in ("leave", "ban"):
                departures[who] = (joined.pop(who), pos)
        elif op == "departure":
            who, pos, *checks = args
            if who in departures and departures[who][1] == pos and all(checks):
                phases.append(list(departures[who]))
            else:
                phases.append([])
        elif op == "live":
            phases.append(sorted(anchors))
        elif op == "unavailable":
            phases.append("dependency_missing")
        elif op == "anchor":
            who, pos = args
            if who in opens and pos >= opens[who]:
                anchors[who] = opens.pop(who)
                head = pos
        elif op == "terminate":
            pending = []
            required = ("governor", "signer_fact", "producer_type", "target_account",
                        "predecessor", "route", "generation")
            # Resolve the shared interval before classifying any item for installation.
            for kind, who, pos, *checks in args:
                proof = checks[0] if checks else {}
                valid = kind in ("leave", "ban") and all(proof.get(k, True) for k in required)
                if (valid and not frozen and head is not None and set(anchors) == {who}
                        and head + 1 < proof.get("floor", 0) <= pos):
                    head = None
                    anchors.clear()
                pending.append((pos, who, valid))
            classified = []
            for pos, who, valid in pending:
                if frozen:
                    classified.append((pos, "frozen"))
                elif not valid:
                    classified.append((pos, "rejected"))
                elif head is None:
                    seals[who] = max(seals.get(who, -1), pos)
                    close(who, pos)
                    classified.append((pos, "private"))
                else:
                    classified.append((pos, "stream", who))
            for pos, mode, *actors in classified:
                if mode in ("rejected", "frozen"):
                    phases.append(mode)
                elif pos in first:
                    phases.append(first[pos][0])
                elif mode == "private" and any(j < pos for j in opens.values()):
                    phases.append("dependency_missing")
                elif mode == "stream" and pos > head + 1:
                    phases.append("dependency_missing")
                else:
                    if mode == "stream":
                        outcome = "duplicate" if pos <= head else "stored"
                        head = max(head, pos)
                        if anchors.get(actors[0], pos + 1) < pos:
                            anchors.pop(actors[0])
                        first[pos] = (outcome, "continuous_stream")
                    else:
                        first[pos] = ("stored", "private_termination_seal")
                    phases.append(first[pos][0])
        elif op == "install":
            pos, *attachment = args
            if frozen:
                phases.append("frozen")
            elif head is None or pos > head + 1:
                phases.append("dependency_missing")
            elif pos in bindings and bindings[pos] != attachment:
                phases.append("duplicate_conflict")
            else:
                bindings[pos] = attachment
                outcome = "duplicate" if pos <= head else "stored"
                phases.append(first.setdefault(pos, (outcome, "continuous_stream"))[0])
                head = max(pos, head)
                if attachment:
                    welcome.setdefault(pos, [attachment, "queued"])
        elif op == "welcome":
            pos, terminal = args
            welcome[pos][1] = terminal
        elif op == "fork":
            if args[0] in first:
                frozen = True
        elif op == "scan":
            pos, = args
            if not frozen and (head is None or pos == head + 1):
                head = pos
        elif op == "send":
            label, *items = args
            requests[label] = select_batch(items, status)
            phases.append(requests[label])
        elif op == "reply":
            label, *outcomes = args
            confirm(requests, status, label, outcomes)
        elif op == "fanout":
            count, = args
            items = [(i, i, True) for i in range(count)]
            requests["wide"] = select_batch(items, status)
        elif op == "partial":
            count, = args
            outcomes = ["stored"] * count + ["dependency_missing"] * (len(requests["wide"]) - count)
            confirm(requests, status, "wide", outcomes)
            phases.append(select_batch(items, status))
        else:
            raise ValueError(op)
    result = {"phases": phases, "head": head}
    if seals:
        result.update(seals=seals, invalidated=sorted(invalidated))
    if opens:
        result["opens"] = opens
    if welcome:
        result["welcome"] = [v[1] for v in welcome.values()]
    if status:
        result["delivered"] = sum(v == "delivered" for v in status.values())
        result["cancelled"] = [i for i, v in status.items() if v == "cancelled_authority_lost"]
    return result
