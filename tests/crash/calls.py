"""Random filesystem calls that all succeed."""
from expect import Namespace

WEIGHTS = {"create": 6, "write": 10, "rewrite": 4, "truncate": 2, "fsync": 4, "rename": 4, "unlink": 5, "mkdir": 2,
           "rmdir": 1, "link": 1, "symlink": 1}
MORE = {"chmod": 1, "sync": 1, "orphan": 2, "close": 2}


def random_ops(rng, count, room=750, more=False, start=None):
    """Enough overwriting, renaming and deleting to reuse blocks and go around the journal a few times.

    room is how many blocks the files may take. more adds calls that ToyFS does not have: chmod, sync,
    and files that are written after their last name is gone. start is a Namespace to go on from.
    """
    world, ops = start.copy() if start else Namespace(), []
    weights = {**WEIGHTS, **(MORE if more else {})}

    def do(*op):
        world.apply(op)
        ops.append(op)

    def used(paths):
        live = {*world.names.values(), *world.opened.values()}
        return sum(len(world.nodes[n][2]) // 4096 + 2 for n in live if world.nodes[n][0] == "f") + len(paths) // 8

    while len(ops) < count:
        paths = world.snapshot()
        files = sorted(p for p, node in paths.items() if node[0] == "f")
        folders = sorted(p for p, node in paths.items() if node[0] == "d")
        fresh = "%s/%s%d" % (rng.choice(folders).rstrip("/"), rng.choice("abc"), rng.randrange(50))
        kind = rng.choices([*weights], [*weights.values()])[0]
        if fresh in paths or fresh in world.opened:
            continue
        if used(paths) > room * 2 // 3 and (files or world.opened):
            if world.opened and (not files or rng.random() < 0.5):
                do("close", rng.choice(sorted(world.opened)))
            else:
                do("unlink", max(files, key=lambda p: len(paths[p][2])))
            continue
        if kind in ("create", "mkdir"):
            do(kind, fresh)
        elif kind == "symlink":
            do(kind, fresh, "t" * rng.choice([3, 132, 133, 150, 4095]))
        elif kind == "sync":
            do(kind)
        elif kind == "close" and world.opened:
            do(kind, rng.choice(sorted(world.opened)))
        elif kind == "rmdir":
            empty = [d for d in folders if d != "/" and not any(p.startswith(d + "/") for p in paths)]
            if empty:
                do(kind, rng.choice(empty))
        if kind not in ("write", "rewrite", "truncate", "fsync", "rename", "unlink", "link", "chmod",
                        "orphan") or not files:
            continue
        name = rng.choice(files)
        size = len(paths[name][2])
        data = rng.randbytes(1) * rng.choice([1, 100, 4096, 5000, 30000, 300000])
        if len(ops) % 50 > 40:                  # now and then only large transactions, to fill the journal
            name = max(files, key=lambda p: len(paths[p][2]))
            if ops[-1][0] == "write":
                do("fsync", name)
            else:
                do("write", name, rng.randrange(20000), rng.randbytes(1) * rng.randrange(200000, 400000))
        elif kind == "write" and size + len(data) < 500000:
            do("write", name, size + rng.choice([0, 0, 0, 1, 9000]), data)
        elif kind == "rewrite" and size:
            do("write", name, rng.randrange(size), data)
        elif kind == "truncate":
            do(kind, name, rng.randrange(size + 5000))
        elif kind == "link":
            do(kind, name, fresh)
        elif kind == "chmod":
            do(kind, name, rng.choice([0o600, 0o644, 0o755, 0o4711]))
        elif kind == "rename":
            other = rng.choice([fresh, rng.choice(files)])
            if name not in world.opened and other not in world.opened and (
                    other == fresh or paths[other][3] != paths[name][3]):
                do(kind, name, other)
        elif kind in ("unlink", "fsync") and name not in world.opened:
            do(kind, name)
        elif kind == "orphan" and name not in world.opened:
            do("open", name)
            do("write", name, size, data)
            do("unlink", name)
            do("write", name, 0, data)
    return ops
