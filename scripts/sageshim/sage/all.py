"""sage.all compatibility shim for the maintained lattice-estimator.

This sandbox has no SageMath. The estimator (github.com/malb/lattice-
estimator, commit 67e4e7d) imports 29 names from sage.all; this module
provides them backed by math + mpmath + scipy + fractions:

  * plain double math for the reduction-cost path (RC.beta etc.: the
    upstream code path itself computes in double precision there),
  * mpmath-backed RealField for explicitly high-precision calls,
  * scipy.stats-backed RealDistribution (chisquared / beta CDFs used
    by estimator.prob),
  * an exact truncated power-series ring over QQ (fractions.Fraction)
    for estimator.gb's PowerSeriesRing usage,
  * tolerant stubs for the purely symbolic/plotting names (var,
    find_fit, line) that the SIS path never calls.

Equivalence is not assumed: scripts/ecyc_estimator_audit.py validates
the shim against the estimator's own doctests (8/8, including exact
reproduction of the Dilithium2_MSIS_WkUnf and SIS(113,2048,16)∞
LGSA results) before any instance is estimated.

Known deviation (documented in the audit): Sage's MPFR-backed RR keeps
probabilities below 2^-1074 finite while IEEE doubles underflow. The
audit script patches estimator.prob.amplify to treat underflowed
per-trial probabilities as infeasible — the same conclusion Sage's
optimizer reaches.
"""
import math
from fractions import Fraction
from functools import lru_cache

import mpmath
from scipy import stats as _stats
from scipy.optimize import brentq

from math import ceil, floor, sqrt, pi, e, erf, tanh  # noqa: F401

round = round  # builtin round, re-exported for `from sage.all import round`
oo = math.inf
euler_gamma = float(mpmath.euler)


def zeta(s):
    return float(mpmath.zeta(s))


def coth(x):
    return 1.0 / math.tanh(x)


def log(x, base=None):
    """Sage log with optional base; tolerates 0, ±oo and huge ints."""
    if x == oo:
        return oo
    if x == -oo:
        return math.nan
    try:
        v = math.log(x)
    except ValueError:
        return -oo
    except OverflowError:
        # int too large for double conversion (e.g. binomial(3000, 1500))
        v = float(mpmath.log(mpmath.mpf(int(x))))
    if base is None:
        return v
    return v / math.log(base)


def exp(x):
    try:
        return math.exp(x)
    except OverflowError:
        return oo


def binomial(n, k):
    if k < 0 or k > n:
        return 0
    return math.comb(int(n), int(k))


def prod(iterable, start=None):
    """Sage-style prod with positional start (math.prod is kw-only)."""
    from math import prod as _prod
    if start is None:
        return _prod(iterable)
    return _prod(iterable, start=start)


def ZZ(x):
    if x == oo or x == -oo:
        raise OverflowError("cannot convert ±oo to ZZ")
    return int(x)


def QQ(x):
    return Fraction(x)


class _R(float):
    """Float with the Sage RealNumber probes the estimator uses."""

    __slots__ = ()

    def is_NaN(self):
        return self != self

    def is_positive_infinity(self):
        return self == math.inf

    def prec(self):
        return 53


def RR(x):
    if x == oo or x == -oo:
        return x
    return _R(float(x))


class _RealField:
    """mpmath-backed arbitrary-precision real field."""

    def __init__(self, prec):
        self._prec = int(prec)

    @property
    def prec(self):
        return self._prec

    def __call__(self, x):
        dps = max(15, int(self._prec // 3.2) + 2)
        with mpmath.workdps(dps):
            return mpmath.mpf(x)


def RealField(prec):
    return _RealField(prec)


class _RDF:
    """Real double field: float conversions plus .pi()."""

    def __call__(self, x):
        return float(x)

    @staticmethod
    def pi():
        return math.pi


RDF = _RDF()


class _ParentStub:
    """parent(x): callers only probe .prec(); the nd.py path catches
    AttributeError and falls back to RR."""

    def prec(self):
        raise AttributeError("shim: no precision ring")


def parent(x):
    return _ParentStub()


def cached_function(f=None, **kwargs):
    """Sage cached_function as functools.lru_cache(maxsize=None)."""
    if f is None:
        def decorator(g):
            return lru_cache(maxsize=None)(g)
        return decorator
    return lru_cache(maxsize=None)(f)


def find_root(f, a, b, maxiter=100, **kwargs):
    """Brent root finding with Sage's RuntimeError-on-failure contract."""
    try:
        return brentq(f, float(a), float(b), maxiter=maxiter)
    except (ValueError, RuntimeError) as ex:
        raise RuntimeError(f"find_root: no root in [{a}, {b}]: {ex}")


def find_fit(*args, **kwargs):
    raise NotImplementedError("sageshim: find_fit not implemented")


def var(name):
    return name


def line(*args, **kwargs):
    return None


class RealDistribution:
    """scipy.stats-backed continuous distributions."""

    def __init__(self, dist, params):
        if dist == "chisquared":
            self._dist = _stats.chi2(df=params)
        elif dist == "beta":
            a, b = params
            self._dist = _stats.beta(a, b)
        elif dist == "gaussian":
            mu, sigma = params
            self._dist = _stats.norm(loc=mu, scale=sigma)
        else:
            raise NotImplementedError(f"sageshim: distribution {dist!r}")

    def cum_distribution_function(self, x):
        return float(self._dist.cdf(x))


class _Series:
    """Truncated power series over QQ (exact Fraction coefficients)."""

    __slots__ = ("c", "ring")

    def __init__(self, coeffs, ring):
        self.ring = ring
        c = list(coeffs)
        del c[ring.prec:]
        self.c = [Fraction(v) for v in c]

    # -- ring plumbing ------------------------------------------------
    def add_bigoh(self, prec):
        return _Series(self.c[:prec], self.ring)

    def _pad(self, other):
        n = max(len(self.c), len(other.c))
        a = self.c + [Fraction(0)] * (n - len(self.c))
        b = other.c + [Fraction(0)] * (n - len(other.c))
        return a, b

    def __add__(self, o):
        if isinstance(o, (int, Fraction)):
            o = _Series([Fraction(o)], self.ring)
        a, b = self._pad(o)
        return _Series([x + y for x, y in zip(a, b)], self.ring)

    __radd__ = __add__

    def __neg__(self):
        return _Series([-x for x in self.c], self.ring)

    def __sub__(self, o):
        if isinstance(o, (int, Fraction)):
            o = _Series([Fraction(o)], self.ring)
        a, b = self._pad(o)
        return _Series([x - y for x, y in zip(a, b)], self.ring)

    def __rsub__(self, o):
        if isinstance(o, (int, Fraction)):
            return _Series([Fraction(o)], self.ring) - self
        raise TypeError

    def __mul__(self, o):
        if isinstance(o, (int, Fraction)):
            return _Series([x * Fraction(o) for x in self.c], self.ring)
        out = [Fraction(0)] * min(self.ring.prec,
                                  len(self.c) + len(o.c) - 1)
        for i, x in enumerate(self.c):
            if x == 0:
                continue
            for j, y in enumerate(o.c):
                if i + j >= len(out):
                    break
                out[i + j] += x * y
        return _Series(out, self.ring)

    __rmul__ = __mul__

    def __pow__(self, n):
        if not isinstance(n, int):
            raise TypeError("sageshim: non-integer series exponent")
        if n < 0:
            return self._inv() ** (-n)
        base = _Series(self.c, self.ring)
        result = _Series([Fraction(1)], self.ring)
        while n:
            if n & 1:
                result = result * base
            base = base * base
            n >>= 1
        return result

    def _inv(self):
        """Exact series inverse (constant term must be a unit)."""
        if not self.c or self.c[0] == 0:
            raise ZeroDivisionError("series constant term is zero")
        out = [Fraction(0)] * self.ring.prec
        out[0] = Fraction(1) / self.c[0]
        for k in range(1, self.ring.prec):
            acc = Fraction(0)
            for j in range(1, k + 1):
                if j < len(self.c):
                    acc += self.c[j] * out[k - j]
            out[k] = -acc * out[0]
        return _Series(out, self.ring)

    def __truediv__(self, o):
        if isinstance(o, (int, Fraction)):
            return self * _Series([Fraction(1) / Fraction(o)], self.ring)
        return self * o._inv()

    def __getitem__(self, i):
        return self.c[i] if i < len(self.c) else Fraction(0)


class PowerSeriesRing:
    """Truncated power series ring over QQ for estimator.gb."""

    def __init__(self, base, name, prec):
        self.base = base
        self.name = name
        self.prec = int(prec)

    def gen(self):
        return _Series([0, 1], self)

    def __call__(self, x):
        return _Series([Fraction(x)], self)


# names imported by the estimator (keep in sync with the import scan)
__all__ = [
    "PowerSeriesRing", "QQ", "RDF", "RR", "RealDistribution", "RealField",
    "ZZ", "binomial", "cached_function", "ceil", "coth", "e", "erf",
    "euler_gamma", "exp", "find_fit", "find_root", "floor", "line", "log",
    "oo", "parent", "pi", "prod", "round", "sqrt", "tanh", "var", "zeta",
]
