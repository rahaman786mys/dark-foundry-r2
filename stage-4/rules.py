"""Pure rules of the Exposure service (spec stage 3, with stages 1-2 retained).

Nothing here touches the network, the clock or the journal: these are the arithmetic of
ecosystems, versions, ranges, days, fix-by dates, weights, slot costs and the daily plan,
so they can be read as the specification they implement.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64
_N = r"(?:0|[1-9][0-9]{0,8})"

PLAIN = re.compile(rf"{_N}\.{_N}\.{_N}")
WREN = re.compile(rf"({_N})\.({_N})\.({_N})"
                  r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                  r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                   rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_ecosystem(text) -> bool:
    """Whether `text` is one of the four ecosystems (stage 2, Ecosystems)."""
    return isinstance(text, str) and text in ECOSYSTEMS


def is_package(text) -> bool:
    """Whether `text` is a package name (stage 1, section 3)."""
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_id(text) -> bool:
    """Whether `text` is an id (stage 1, section 3)."""
    return isinstance(text, str) and IDENT.fullmatch(text) is not None


def _wren(text: str) -> tuple:
    found = WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if re.fullmatch(_N, identifier) is None:
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str) -> tuple:
    found = HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(number or 0)


def _weight(char: str) -> int:
    """Spec stage 2, crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
            if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": lambda text: tuple(int(n) for n in text.split(".")),
           "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by. Raises ValueError for anything else."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    if ecosystem == "plain" and PLAIN.fullmatch(text) is None:
        raise ValueError(f"not a plain version: {text!r}")
    return _ORDERS[ecosystem](text)


def is_version(ecosystem: str, text) -> bool:
    """Whether `text` is a version of `ecosystem` (stage 2, Versions)."""
    try:
        order(ecosystem, text)
    except (ValueError, TypeError):
        return False
    return True


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether `a` and `b` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def ascending(ecosystem: str, versions) -> list:
    """`versions` in the ecosystem's order, oldest first."""
    return sorted(versions, key=lambda text: order(ecosystem, text))


def inside(ecosystem: str, text: str, ranges) -> bool:
    """Whether version `text` lies inside any of `ranges` (stage 1, section 3)."""
    at = order(ecosystem, text)
    return any((one["introduced"] is None or at >= order(ecosystem, one["introduced"]))
               and (one["fixed"] is None or at < order(ecosystem, one["fixed"]))
               for one in ranges)


def covers(advisory: dict, text: str) -> bool:
    """Whether the advisory's ranges contain version `text` (stage 1, sections 3 and 7)."""
    return inside(advisory["ecosystem"], text, advisory["ranges"])


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (stage 1, section 9)."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def weight(criticality: int, severity: int, exploited_day, day: int, due: int) -> int:
    """An open exposure's weight on `day` (stage 1, section 11)."""
    risk = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        risk *= 10
    if day > due:
        risk *= 5
    return risk


def windowed(day: int, windows) -> bool:
    """Whether `day` falls in a deployment's maintenance windows (stage 1, section 3)."""
    return day % 7 in windows


def frozen(state: dict, deployment_id: str, day: int) -> bool:
    """Whether a deployment is frozen on `day` (stage 2, Freezes)."""
    return any(start <= day <= until
               for start, until in state.get("freezes", {}).get(deployment_id, ()))


def yanked(state: dict, ecosystem: str, package: str, text: str) -> bool:
    """Whether a released version is yanked (stage 2, Yanked releases)."""
    return order(ecosystem, text) in state.get("yanked", {}).get((ecosystem, package), ())


def accepted(state: dict, deployment_id: str, advisory_id: str, day: int) -> bool:
    """Whether the exposure is accepted on `day` (stage 4, Accepted risk)."""
    return any(one["deployment_id"] == deployment_id
               and one["advisory_id"] == advisory_id
               and one["from"] <= day <= one["until"]
               for one in state.get("acceptances", ()))


def cost(upgrades) -> int:
    """The slots `upgrades` take (stage 2, Plans)."""
    groups = {(one["ecosystem"], one["package"], order(one["ecosystem"], one["version"]))
              for one in upgrades if one["ecosystem"] != "plain"}
    return len(groups) + sum(one["ecosystem"] == "plain" for one in upgrades)


def needs(state: dict, key: tuple, version: str) -> list:
    """What the release of `version` of `key` requires (stage 3, Requirements).

    Each entry is `(package name, range)`; the package is in `key`'s ecosystem.
    """
    return state.get("requires", {}).get(key, {}).get(order(key[0], version), ())


def holds(ecosystem: str, version, wanted: dict) -> bool:
    """Whether a requirement's `range` holds for `version` (stage 3, Requirements)."""
    if version is None:
        return False
    at = order(ecosystem, version)
    introduced, fixed = wanted["introduced"], wanted["fixed"]
    return (introduced is None or at >= order(ecosystem, introduced)) and \
        (fixed is None or at < order(ecosystem, fixed))


def via(state: dict, running: dict) -> dict:
    """For each running package key, the top-level names that reach it (stage 3, Top-level).

    `running` maps `(ecosystem, package)` to a version. A package is top-level when no other
    running package requires it; reachability follows requirement edges between running
    packages. Each name appears once, sorted as a string (the ledger's A1).
    """
    edges = {}
    for key, version in running.items():
        edges[key] = [(key[0], one["package"]) for one in needs(state, key, version)
                      if (key[0], one["package"]) in running]
    required = {dep for found in edges.values() for dep in found}
    found: dict[tuple, set] = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            found[key].add(top[1])
            stack.extend(edges[key])
    return {key: sorted(names) for key, names in found.items()}


def _plan_pairs(state: dict, day: int) -> dict:
    """Open exposures a plan may act on, as (deployment, key) -> running version and rows."""
    deploys, advisories = state["deployments"], state["advisories"]
    pairs: dict[tuple, dict] = {}
    bounds: dict[str, tuple] = {}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        deployment = deploys[deployment_id]
        if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
            continue
        key = (exposure["ecosystem"], exposure["package"])
        entry = pairs.setdefault((deployment_id, key),
                                 {"running": exposure["version"], "rows": []})
        advisory = advisories[advisory_id]
        compiled = bounds.get(advisory_id)
        if compiled is None:
            ecosystem = advisory["ecosystem"]
            compiled = tuple((None if one["introduced"] is None
                              else order(ecosystem, one["introduced"]),
                              None if one["fixed"] is None
                              else order(ecosystem, one["fixed"]))
                             for one in advisory["ranges"])
            bounds[advisory_id] = compiled
        entry["rows"].append((compiled, weight(
            deployment["criticality"], advisory["severity"], advisory["exploited_day"],
            day, exposure["fix_by"])))
    return pairs


def _targets(state: dict) -> dict:
    """Every package key to its released, non-yanked versions, oldest first."""
    made = {}
    for key, versions in state["releases"].items():
        gone = state["yanked"].get(key, ())
        ecosystem = key[0]
        made[key] = sorted(((order(ecosystem, one), one) for one in versions
                            if order(ecosystem, one) not in gone),
                           key=lambda one: one[0])
    return made


def _moved(upgrades, deployment_id: str) -> dict:
    """The upgrades of one deployment, as package key -> the version they move to."""
    return {(one["ecosystem"], one["package"]): one["version"]
            for one in upgrades if one["deployment_id"] == deployment_id}


def broken(state: dict, deployment_id: str, moves: dict):
    """The first requirement rule 3 leaves broken after `moves`, or None (stage 3, Plans).

    `moves` maps package key -> the version the deployment would run. A requirement is
    checked when the package that requires it or the package it requires is moved.
    """
    running = dict(running_of(state, deployment_id))
    running.update(moves)
    moved = set(moves)
    for key, version in running.items():
        for one in needs(state, key, version):
            dep, wanted = one["package"], one["range"]
            depkey = (key[0], dep)
            if (key in moved or depkey in moved) and \
                    not holds(key[0], running.get(depkey), wanted):
                return key, version, depkey, wanted, running.get(depkey)
    return None


def running_of(state: dict, deployment_id: str) -> dict:
    """What a deployment runs now: the last scan by day, then by acceptance order (stage 4)."""
    scans = state["scans"].get(deployment_id) or []
    return scans[-1]["packages"] if scans else {}


def index_of(state: dict, deployment_id: str) -> dict:
    """A deployment's running packages and requirement edges, once (stage 3, rule 3)."""
    running = dict(running_of(state, deployment_id))
    holders = {}
    for key, version in running.items():
        for one in needs(state, key, version):
            dep = (key[0], one["package"])
            holders.setdefault(dep, []).append(key)
    return {"state": state, "running": running, "holders": holders, "needs": {}}


def _n(index: dict, key: tuple, version) -> list:
    """`needs` for one index, cached: the same release is asked many times."""
    cache = index["needs"]
    marker = (key, version)
    found = cache.get(marker)
    if found is None:
        found = cache[marker] = needs(index["state"], key, version)
    return found


def broken_index(index: dict, moves: dict):
    """`broken` using a prebuilt `index_of`, touching only the moved packages."""
    state, holders = index["state"], index["holders"]
    effective = {**index["running"], **moves}
    for key in moves:
        version = effective[key]
        for one in _n(index, key, version):
            dep = (key[0], one["package"])
            if not holds(key[0], effective.get(dep), one["range"]):
                return key, version, dep, one["range"], effective.get(dep)
        for holder in holders.get(key, ()):
            if holder in moves:
                continue
            for one in _n(index, holder, effective.get(holder)):
                if (holder[0], one["package"]) == key:
                    if not holds(holder[0], effective.get(key), one["range"]):
                        return (holder, effective.get(holder), key, one["range"],
                                effective.get(key))
                    break
    return None


def broken_one(index: dict, base: dict, key: tuple, version: str):
    """Whether adding `key` at `version` to an already compatible `base` breaks rule 3.

    Only requirements of the moved package and requirements on it can change.
    """
    state, holders = index["state"], index["holders"]
    effective = {**index["running"], **base, key: version}
    for one in _n(index, key, version):
        dep = (key[0], one["package"])
        if not holds(key[0], effective.get(dep), one["range"]):
            return key, version, dep, one["range"], effective.get(dep)
    for holder in holders.get(key, ()):
        if holder == key:
            continue
        held = effective.get(holder)
        for one in _n(index, holder, held):
            if (holder[0], one["package"]) == key:
                if not holds(holder[0], version, one["range"]):
                    return holder, held, key, one["range"], version
                break
    return None


def broken_some(index: dict, effective: dict, keys, extra_holders=None):
    """Check rule 3 for `keys` only, in an otherwise compatible `effective` state."""
    state, holders = index["state"], index["holders"]
    for key in keys:
        version = effective.get(key)
        if version is None:
            continue
        for one in _n(index, key, version):
            dep = (key[0], one["package"])
            if not holds(key[0], effective.get(dep), one["range"]):
                return key, version, dep, one["range"], effective.get(dep)
        found = list(holders.get(key, ()))
        if extra_holders:
            found += extra_holders.get(key, ())
        for holder in found:
            held = effective.get(holder)
            for one in _n(index, holder, held):
                if (holder[0], one["package"]) == key:
                    if not holds(holder[0], effective.get(key), one["range"]):
                        return holder, held, key, one["range"], effective.get(key)
                    break
    return None


def _delta(ecosystem: str, package: str, version: str, groups: set) -> tuple:
    """The slots one upgrade adds to a plan already holding `groups` (stage 2, Plans)."""
    if ecosystem == "plain":
        return 1, groups
    group = (ecosystem, package, order(ecosystem, version))
    return (0 if group in groups else 1), groups | {group}


def _closing(state: dict, slots: int, done: set, deployment_id: str, targets: dict,
             closers: list, key: tuple, used: int, groups: set, base: dict, index: dict,
             node_limit: int = 1000, truncated=None):
    """One set of upgrades of `deployment_id` that rule 3 allows with `upgrades` and that
    moves `key` to a version in `targets`, or None (stage 3, rule 4).

    The set has at most one upgrade per package. A broken requirement is mended by moving
    the required package into its range or by moving the requiring package to a newer
    release; every package the set moves is a choice that also appears in such a solution.
    """
    running = running_of(state, deployment_id)
    seen: set = set()
    nodes = [0]
    extra_holders: dict = {}
    for holder, held in base.items():
        for one in _n(index, holder, held):
            extra_holders.setdefault((holder[0], one["package"]), []).append(holder)

    def newer(package: tuple) -> list:
        if package not in running or (deployment_id, package) in done:
            return []
        at = order(package[0], running[package])
        return [version for order_at, version in targets.get(package, ())
                if order_at > at]

    def search(chosen: dict, spent: int, held_groups: set):
        nodes[0] += 1
        if nodes[0] > node_limit:
            if truncated is not None:
                truncated[0] = True
            return None
        marker = frozenset(chosen.items())
        if marker in seen:
            return None
        seen.add(marker)
        if spent > slots:
            return None
        extra = [{"deployment_id": deployment_id, "ecosystem": one[0], "package": one[1],
                  "version": chosen[one]} for one in chosen]
        problem = broken_some(index, {**index["running"], **base, **chosen}, chosen,
                              extra_holders)
        if problem is None:
            return extra
        holder, _, dep, wanted, _ = problem
        ecosystem = holder[0]
        options = [(dep, version) for version in newer(dep) if dep not in chosen
                   and holds(ecosystem, version, wanted)]
        options += [(holder, version) for version in newer(holder) if holder not in chosen]
        for package, version in options:
            add, made = _delta(package[0], package[1], version, held_groups)
            found = search({**chosen, package: version}, spent + add, made)
            if found:
                return found
        return None

    for version in closers:
        add, made = _delta(key[0], key[1], version, groups)
        found = search({key: version}, used + add, made)
        if found:
            return found
    return None


def plan_upgrades(state: dict, day: int, slots: int) -> list:
    """The upgrades of a plan for `day` (rules 3 and 4, stage 3, Plans).

    Each open exposure of a deployment in its windows, ranked by weight, is closed by a set
    of upgrades rule 3 allows the plan to carry out together, if one fits in the slots that
    remain. The walk repeats until no exposure can be closed that way, which is exactly
    rule 4's shortfall condition.
    """
    targets = _targets(state)
    bounds = {}
    accepted_today = {(one["deployment_id"], one["advisory_id"])
                      for one in state.get("acceptances", ())
                      if one["from"] <= day <= one["until"]}
    for advisory_id, advisory in state["advisories"].items():
        ecosystem = advisory["ecosystem"]
        bounds[advisory_id] = tuple(
            (None if one["introduced"] is None
             else order(ecosystem, one["introduced"]),
             None if one["fixed"] is None else order(ecosystem, one["fixed"]))
            for one in advisory["ranges"])
    cache: dict[tuple, list] = {}

    def closers_for(advisory_id: str, key: tuple, running_text: str) -> list:
        marker = (advisory_id, key, order(key[0], running_text))
        if marker not in cache:
            cache[marker] = [
                version for at, version in targets.get(key, ())
                if at > marker[2] and not any(
                    (introduced is None or at >= introduced)
                    and (fixed is None or at < fixed)
                    for introduced, fixed in bounds[advisory_id])]
        return cache[marker]

    covers_cache: dict[tuple, frozenset] = {}

    def coverage(key: tuple, at) -> frozenset:
        marker = (key, at)
        found = covers_cache.get(marker)
        if found is None:
            found = covers_cache[marker] = frozenset(
                advisory_id for advisory_id in state["by_package"].get(key, ())
                if any((introduced is None or at >= introduced)
                       and (fixed is None or at < fixed)
                       for introduced, fixed in bounds[advisory_id]))
        return found

    bundles: dict[tuple, dict] = {}
    by_deployment: dict[str, list] = {}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        by_deployment.setdefault(deployment_id, []).append((advisory_id, exposure))
    for deployment_id, held in by_deployment.items():
        deployment = state["deployments"][deployment_id]
        if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
            continue
        for advisory_id, exposure in held:
            if (deployment_id, advisory_id) in accepted_today:
                continue
            advisory = state["advisories"][advisory_id]
            key = (exposure["ecosystem"], exposure["package"])
            entry = bundles.setdefault((deployment_id, key), {
                "weight": 0, "running": exposure["version"], "closers": set(),
                "closed": {}, "eco": key[0]})
            one = weight(deployment["criticality"], advisory["severity"],
                         advisory["exploited_day"], day, exposure["fix_by"])
            entry["weight"] += one
            found = closers_for(advisory_id, key, exposure["version"])
            entry["closers"].update(found)
            for version in found:
                entry["closed"][version] = entry["closed"].get(version, 0) + one
    for entry in bundles.values():
        entry["closers"] = sorted(entry["closers"], key=lambda one: order(entry["eco"], one))
        entry["options"] = sorted(
            ((entry["closed"].get(version, 0), version) for version in entry["closers"]),
            key=lambda one: -one[0])
    ranked = []
    for (deployment_id, key), entry in bundles.items():
        if entry["closers"]:
            ranked.append((-entry["weight"], deployment_id, key))
    ranked.sort(key=lambda one: one[:3])
    upgrades, done, moves = [], set(), {}
    used, groups = 0, set()
    indexes: dict[str, dict] = {}
    searched: dict[tuple, tuple] = {}
    failed_a: dict[tuple, tuple] = {}

    def index_for(deployment_id: str) -> dict:
        if deployment_id not in indexes:
            indexes[deployment_id] = index_of(state, deployment_id)
        return indexes[deployment_id]
    viable_cache: dict[tuple, bool] = {}

    def viable(deployment_id: str, key: tuple) -> bool:
        marker = (deployment_id, key)
        found = viable_cache.get(marker)
        if found is None:
            running = running_of(state, deployment_id)
            index = index_for(deployment_id)
            now_at = order(key[0], running[key])
            holders = index["holders"].get(key, ())
            found = False
            for at, version in targets.get(key, ()):
                if at <= now_at:
                    continue
                ok = True
                for one in _n(index, key, version):
                    dep = (key[0], one["package"])
                    if dep not in running:
                        ok = False
                        break
                    if holds(key[0], running[dep], one["range"]):
                        continue
                    at_dep = order(dep[0], running[dep])
                    if not any(holds(dep[0], other, one["range"])
                               for other_at, other in targets.get(dep, ())
                               if other_at > at_dep):
                        ok = False
                        break
                if ok:
                    for holder in holders:
                        held = running.get(holder)
                        if held is None:
                            continue
                        wanted = next((one["range"] for one in _n(index, holder, held)
                                       if (holder[0], one["package"]) == key), None)
                        if wanted is None or holds(key[0], version, wanted):
                            continue
                        at_holder = order(holder[0], held)
                        def holder_ok(other):
                            other_wanted = next(
                                (one["range"] for one in _n(index, holder, other)
                                 if (holder[0], one["package"]) == key), None)
                            return other_wanted is None or holds(key[0], version,
                                                                  other_wanted)

                        if not any(holder_ok(other)
                                   for other_at, other in targets.get(holder, ())
                                   if other_at > at_holder):
                            ok = False
                            break
                if ok:
                    found = True
                    break
            viable_cache[marker] = found
        return found
    fill_needed = [False]
    while True:
        if used >= slots:
            break
        added = False
        for _, deployment_id, key in ranked:
            entry = bundles[(deployment_id, key)]
            if (deployment_id, key) in done:
                continue
            base = moves.get(deployment_id, {})
            signature = (tuple(sorted(base.items())), len(groups))
            if failed_a.get((deployment_id, key)) == signature:
                continue
            options = []
            for score_at, version in entry["options"]:
                add, made = _delta(key[0], key[1], version, groups)
                if used + add > slots:
                    continue
                options.append(((score_at, -add), version, add, made))
            options.sort(key=lambda one: one[0], reverse=True)
            chosen = None
            for score, version, add, made in options:
                if score[0] > 0 and broken_one(index_for(deployment_id), base,
                                               key, version) is None:
                    chosen = (version, add, made)
                    break
            if chosen is None:
                failed_a[(deployment_id, key)] = signature
                continue
            version, add, made = chosen
            used += add
            groups = made
            moves.setdefault(deployment_id, {})[key] = version
            done.add((deployment_id, key))
            upgrades.append({"deployment_id": deployment_id, "ecosystem": key[0],
                             "package": key[1], "version": version})
            added = True
        if added:
            continue
        pass_truncated = [False]
        for _, deployment_id, key in ranked:
            entry = bundles[(deployment_id, key)]
            if (deployment_id, key) in done:
                continue
            if not viable(deployment_id, key):
                continue
            fitting = [version for version in entry["closers"]
                       if used + _delta(key[0], key[1], version, groups)[0] <= slots]
            if not fitting:
                continue
            base = moves.get(deployment_id, {})
            signature = (tuple(sorted(base.items())), len(groups))
            prior = searched.get((deployment_id, key))
            if prior is not None and prior[0] == signature \
                    and prior[1] == len(groups) and used >= prior[2]:
                continue
            extra = _closing(state, slots, done, deployment_id, targets, fitting, key,
                             used, groups, moves.get(deployment_id, {}),
                             index_for(deployment_id), node_limit=50,
                             truncated=pass_truncated)
            if extra is None:
                searched[(deployment_id, key)] = (signature, len(groups), used)
                continue
            for upgrade in extra:
                add, made = _delta(upgrade["ecosystem"], upgrade["package"],
                                   upgrade["version"], groups)
                used += add
                groups = made
                moves.setdefault(deployment_id, {})[
                    (upgrade["ecosystem"], upgrade["package"])] = upgrade["version"]
                done.add((deployment_id, (upgrade["ecosystem"], upgrade["package"])))
            upgrades.extend(extra)
            added = True
        if not added:
            fill_needed[0] = pass_truncated[0]
            break
    if fill_needed[0] and used < slots and any((deployment_id, key) not in done
                            for _, deployment_id, key in ranked):
        # Spend what is left on safe upgrades: a version that is exposed to no advisory the
        # running one escapes. It cannot create an exposure (stage 1, rule 2), and it keeps
        # rule 4 from depending on the repair search having found every closing set.
        for deployment_id in sorted(state["deployments"]):
            deployment = state["deployments"][deployment_id]
            if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
                continue
            running = running_of(state, deployment_id)
            while used < slots:
                best = None
                for key, now in running.items():
                    if (deployment_id, key) in done:
                        continue
                    ecosystem = key[0]
                    now_at = order(ecosystem, now)
                    holds_now = coverage(key, now_at)
                    for at, version in targets.get(key, ()):
                        if at <= now_at:
                            continue
                        if not coverage(key, at) <= holds_now:
                            continue
                        add, made = _delta(ecosystem, key[1], version, groups)
                        if add == 0 or used + add > slots or \
                                broken_one(index_for(deployment_id),
                                           moves.get(deployment_id, {}),
                                           key, version) is not None:
                            continue
                        if best is None or (add, key) < (best[0], best[2]):
                            best = (add, at, key, version, made)
                if best is None:
                    break
                add, _, key, version, made = best
                used += add
                groups = made
                moves.setdefault(deployment_id, {})[key] = version
                running = {**running, key: version}
                done.add((deployment_id, key))
                upgrades.append({"deployment_id": deployment_id, "ecosystem": key[0],
                                 "package": key[1], "version": version})
    if used < slots:
        # Still short of the slots: fill with rule-3-compatible upgrades that add the fewest
        # newly covered advisories. Rule 4 is then moot, and the choice is the least harmful
        # one available; a plan that closes nothing further need not leave slots unused.
        for deployment_id in sorted(state["deployments"]):
            deployment = state["deployments"][deployment_id]
            if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
                continue
            running = running_of(state, deployment_id)
            while used < slots:
                best = None
                for key, now in running.items():
                    if (deployment_id, key) in done:
                        continue
                    ecosystem, now_at = key[0], order(key[0], now)
                    holds_now = coverage(key, now_at)
                    for at, version in targets.get(key, ()):
                        if at <= now_at:
                            continue
                        extra = len(coverage(key, at) - holds_now)
                        add, made = _delta(ecosystem, key[1], version, groups)
                        if add == 0 or used + add > slots or \
                                broken_one(index_for(deployment_id),
                                           moves.get(deployment_id, {}),
                                           key, version) is not None:
                            continue
                        if best is None or (extra, key) < (best[0], best[2]):
                            best = (extra, at, key, version, made)
                if best is None:
                    break
                _, _, key, version, made = best
                used += 1
                groups = made
                moves.setdefault(deployment_id, {})[key] = version
                running = {**running, key: version}
                done.add((deployment_id, key))
                upgrades.append({"deployment_id": deployment_id, "ecosystem": key[0],
                                 "package": key[1], "version": version})
    upgrades.sort(key=lambda one: (one["deployment_id"], one["ecosystem"], one["package"]))
    return upgrades


def baseline_upgrades(state: dict, day: int, slots: int) -> list:
    """The starting policy of stage 3 (section 14 with rules 3 and 4's changes)."""
    targets = _targets(state)
    ranked = []
    accepted_today = {(one["deployment_id"], one["advisory_id"])
                      for one in state.get("acceptances", ())
                      if one["from"] <= day <= one["until"]}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        deployment = state["deployments"][deployment_id]
        if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
            continue
        if (deployment_id, advisory_id) in accepted_today:
            continue
        advisory = state["advisories"][advisory_id]
        ranked.append((-weight(deployment["criticality"], advisory["severity"],
                               advisory["exploited_day"], day, exposure["fix_by"]),
                       deployment_id, advisory_id, exposure))
    ranked.sort(key=lambda one: one[:3])
    upgrades, done, moves = [], set(), {}
    used, groups = 0, set()
    indexes: dict[str, dict] = {}

    def index_for(deployment_id: str) -> dict:
        if deployment_id not in indexes:
            indexes[deployment_id] = index_of(state, deployment_id)
        return indexes[deployment_id]

    def closers_of(exposure, advisory):
        ecosystem, package = exposure["ecosystem"], exposure["package"]
        running = order(ecosystem, exposure["version"])
        return [version for at, version in targets.get((ecosystem, package), ())
                if at > running and not inside(ecosystem, version, advisory["ranges"])]

    while True:
        added = False
        for _, deployment_id, advisory_id, exposure in ranked:
            key = (exposure["ecosystem"], exposure["package"])
            if (deployment_id, key) in done:
                continue
            for version in closers_of(exposure, state["advisories"][advisory_id]):
                upgrade = {"deployment_id": deployment_id, "ecosystem": key[0],
                           "package": key[1], "version": version}
                add, made = _delta(key[0], key[1], version, groups)
                if used + add > slots:
                    continue
                if broken_one(index_for(deployment_id),
                              moves.get(deployment_id, {}), key, version) is None:
                    upgrades.append(upgrade)
                    used += add
                    groups = made
                    moves.setdefault(deployment_id, {})[key] = version
                    done.add((deployment_id, key))
                    added = True
                    break
        if added:
            continue
        for _, deployment_id, advisory_id, exposure in ranked:
            key = (exposure["ecosystem"], exposure["package"])
            if (deployment_id, key) in done:
                continue
            extra = _closing(state, slots, done, deployment_id, targets,
                             closers_of(exposure, state["advisories"][advisory_id]), key,
                             used, groups, moves.get(deployment_id, {}),
                             index_for(deployment_id), node_limit=300)
            if extra is not None:
                for upgrade in extra:
                    add, made = _delta(upgrade["ecosystem"], upgrade["package"],
                                       upgrade["version"], groups)
                    used += add
                    groups = made
                    moves.setdefault(deployment_id, {})[
                        (upgrade["ecosystem"], upgrade["package"])] = upgrade["version"]
                    done.add((deployment_id, (upgrade["ecosystem"], upgrade["package"])))
                upgrades.extend(extra)
                added = True
                break
        if not added:
            break
    upgrades.sort(key=lambda one: (one["deployment_id"], one["ecosystem"], one["package"]))
    return upgrades



