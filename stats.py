"""Wilson score interval: an honest range for a rate measured on a small sample."""
from math import sqrt


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% interval for k successes out of n tries. With n=48, 20/48 -> about 0.29-0.56."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


if __name__ == "__main__":
    lo, hi = wilson(20, 48)
    print(f"20/48 = {20/48:.0%}, 95% CI {lo:.0%}-{hi:.0%}")
