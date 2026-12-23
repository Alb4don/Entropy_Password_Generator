from itertools import combinations
from math import log2

SIZES = (24, 25, 8, 13)


def accepted(length):
    total = sum(SIZES)
    return sum((-1) ** n * (total - sum(removed)) ** length
               for n in range(len(SIZES) + 1) for removed in combinations(SIZES, n))


print(" ".join(f"-DEXPECTED_BITS_{n}={log2(accepted(n)):.10f}" for n in (12, 20, 128)))
