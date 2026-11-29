"""Exact minimum of the primal hybrid cost models of the Pulles fork and of TabOg.

The models are float copies of the backends' formulas for the MATZOV reduction cost, the GSA,
m = oo, a Gaussian error and a sparse secret narrower than it. minimum() visits every guessing
dimension zeta, skips a block size only on a proven lower bound of its cost, and scans the other
knobs exhaustively, so it returns the global minimum of the model. Logarithms are natural.
"""

from decimal import ROUND_FLOOR, Decimal
from math import ceil, e, log, pi, sqrt

import numpy as np
from scipy.special import betainc, erf, erfc, gammaln

from ..parameters import DiscreteGaussian, SparseTernary

np.seterr(all="ignore")  # infinite and undefined values mark infeasible points

LN2 = log(2.0)
MATZOV_A, MATZOV_B = 0.29613500308205365, 20.387885985467914  # list_decoding-classical
MATZOV_C = 1.0 / (1.0 - 2.0 ** -MATZOV_A)
LN_FAIL = log(0.01)  # amplification to success probability 0.99
SLACK = 1e-9  # margin of every bound against rounding
STRIDE, TAIL = 16, 512  # sampling of the last vectors in the block-size bounds
EPS_MAX = 12  # largest Meet-LWE epsilon scanned. No optimum seen above 6.
# The backends compute 1 - (1 - p)^N in double precision, with a relative error of up to 1e-16 / p.
# Below P_NOISY this exceeds 3e-7 bit, so their value is not checked and the model's is reported.
P_NOISY = 5e-10


def covers(parameters, cost_model, shape_model):
    """(sigma, binary) when the models apply to these parameters, else None."""
    secret, error = parameters.secret, parameters.error
    if (cost_model, shape_model) != ("MATZOV", "GSA") or parameters.samples is not None:
        return None
    if not isinstance(secret, SparseTernary) or not isinstance(error, DiscreteGaussian):
        return None
    sigma, density = float(error.stddev), secret.h / parameters.n
    if secret.h == 0 or density >= sigma ** 2:
        return None
    return sigma, secret.positive == 0 or secret.negative == 0


def noisy(point, rotations):
    return rotations > 1 and point["p"] < P_NOISY


def rounded(bits):
    """A cost in bits as a Decimal rounded down."""
    if bits == np.inf:
        return Decimal("Infinity")
    return Decimal(bits).quantize(Decimal("1e-12"), rounding=ROUND_FLOOR)


def lc(n, k):
    """ln binomial(n, k)."""
    return gammaln(n + 1.0) - gammaln(k + 1.0) - gammaln(n - k + 1.0)


def delta(beta):
    beta = np.asarray(beta, dtype=float)
    value = (beta / (2 * pi * e) * (pi * beta) ** (1 / beta)) ** (1 / (2 * (beta - 1)))
    return np.where(beta == 40, 1.01295, value)


def _sieve(beta):
    """ln of one MATZOV sieve call in dimension beta >= 20, without the factor C."""
    d4f = np.maximum(beta * log(4 / 3) / np.log(beta / (2 * pi * e)), 0.0)
    return (MATZOV_A * (beta - d4f) + MATZOV_B) * LN2


def ln_bkz(beta, d):
    """ln of the MATZOV cost of BKZ-beta on a basis of rank d."""
    beta, d = np.asarray(beta, dtype=float), np.asarray(d, dtype=float)
    tours = np.log(MATZOV_C * np.maximum(d - beta, 1)) + log(MATZOV_C) + _sieve(beta)
    enum = (0.270188776350190 * beta * np.log(beta) - 1.0192050451318417 * beta
            + 16.10253135200765 + log(100, 2)) * LN2 + np.log(np.where(beta < d, 8 * d, 1))
    return np.logaddexp(3 * np.log(d), np.where(beta < 20, enum, tours))


BETAS = np.arange(40, 1755)  # the backends' block sizes, up to max_beta
# A lower bound on ln_bkz(beta, d) for every d, non-decreasing in beta.
GATES = 2 * log(MATZOV_C) + _sieve(BETAS.astype(float))


def ln_reps(lnp):
    """ln of the number of repetitions to reach 0.99, as amplify computes it."""
    p = np.exp(lnp)
    exact = np.log(np.ceil(LN_FAIL / np.log1p(-p)))
    return np.where(p > 0.99, 0.0, np.where(p > 1e-9, exact, log(-LN_FAIL) - lnp))


def ln_reps_lower(lnp):
    """A lower bound on ln_reps, with R(xU) >= R(x) / U for U <= 1 since -ln(1 - x) is convex."""
    return np.maximum(log(-LN_FAIL) - np.log(-np.log1p(-np.exp(np.minimum(lnp, 0.0)))), 0.0)


def log1mexp(a):
    """ln(1 - exp(a)) for a <= 0."""
    return np.where(a > -LN2, np.log(-np.expm1(a)), np.log1p(-np.exp(a)))


def _front(lnp, cost):
    """Indices not dominated by another one with a larger lnp and a smaller cost."""
    order = np.lexsort((-lnp, cost))
    p = lnp[order]
    previous = np.concatenate(([-np.inf], np.maximum.accumulate(p)[:-1]))
    return order[(p > previous) & np.isfinite(cost[order])]


def _bound(lnp, s, up, bkz):
    """Lower bound per block size: the minimum over the guesses of reps(p U) (bkz + s).

    lnp is per guess, up >= ln U and bkz are per block size, s per guess or per both.
    """
    reps = ln_reps_lower(lnp + np.asarray(up)[..., None])
    return np.min(reps + np.logaddexp(bkz[..., None], s), axis=-1)


class _Model:
    """GSA basis of rank d for BKZ-beta on n - zeta secret coordinates scaled by xi."""

    def __init__(self, n, logq, h, sigma, secret_variance):
        self.n, self.h, self.sigma = n, h, sigma
        self.logq, self.lnq = logq, logq * LN2
        self.lnxi = log(sigma) - log(secret_variance) / 2

    def norms(self, zeta, beta, d, i):
        """log2 |b_i*| for i counted from the first vector."""
        nz = self.n - zeta
        logvol = self.logq * (d - nz) + self.lnxi / LN2 * nz
        return (d - 1 - 2 * i) * np.log2(delta(beta)) + logvol / d

    def tail(self, zeta, betas, d):
        """log2 |b_i*| at every STRIDE-th vector from the end, per block size, and a mask.

        A factor that grows with |b_i*| is at most its value at the vector that ends each block
        of STRIDE vectors counted from the end, so STRIDE times the sum of these values bounds
        the sum over the last TAIL vectors. Blocks that do not fit in d are dropped.
        """
        i = d[:, None] - np.arange(STRIDE, TAIL + 1, STRIDE)
        return self.norms(zeta, betas[:, None], d[:, None], i), i >= 0

    def best(self, zeta, limit):
        """The minimum (ln cost, point) at zeta if it is below limit, else None."""
        bounds = self.bounds(zeta, limit + SLACK)
        if bounds is None:
            return None
        betas, lb = bounds
        found = None
        for i in np.argsort(lb):
            if lb[i] >= limit + SLACK:
                break
            point = self.evaluate(zeta, int(betas[i]), limit + SLACK)
            if point is not None and point[0] < limit:
                limit, found = point[0], point
        return found


def minimum(model):
    """The global minimum (bits, point) of a model, or (inf, None)."""
    zetas = model.zetas
    step = max(1, len(zetas) // 256)
    grid = zetas[::step]
    best = (np.inf, None)
    # A grid first, from the middle outwards, to tighten the bound early.
    order = sorted(grid, key=lambda z: abs(z - zetas[len(zetas) // 2]))
    for i in range(2):
        for zeta in order:
            point = model.best(zeta, best[0])
            if point is not None:
                best = point
        if i == 0:
            centre = zetas[len(zetas) // 2] if best[1] is None else best[1]["zeta"]
            order = sorted(set(zetas) - set(grid), key=lambda z: abs(z - centre))
    return best[0] / LN2, best[1]


def meet_counts(zeta, hw, eps, binary):
    """ln of the REP-1 depth-2 counts for a guess s of even weight hw on zeta coordinates.

    Returns (representations s = s1 + s2, level-1 space, left and right level-2 lists, valid).
    Ternary s, as in the fork: s1 and s2 have hw / 2 + eps nonzero coefficients of any sign.
    Binary s: s1 and s2 are ternary with hw / 2 + eps coefficients 1 and eps coefficients -1.
    Each 1 of s is 1 + 0 or 0 + 1, hw / 2 of each, and 2 eps of its zeros are 1 - 1 or -1 + 1.
    """
    n1, n2 = (zeta + 1) // 2, zeta // 2
    w0 = hw // 2
    w1 = w0 + eps
    o1, o2 = (w1 + 1) // 2, w1 // 2
    if not binary:
        reps = lc(zeta - hw, eps) + lc(hw, w0) + eps * LN2
        space = lc(zeta, w1) + w1 * LN2
        left, right = lc(n1, o1) + o1 * LN2, lc(n2, o2) + o2 * LN2
        valid = (hw + eps <= zeta) & (o1 <= n1) & (o2 <= n2)
    else:
        m1, m2 = (eps + 1) // 2, eps // 2
        reps = lc(hw, w0) + lc(zeta - hw, eps) + lc(zeta - hw - eps, eps)
        space = lc(zeta, w1) + lc(zeta - w1, eps)
        left, right = lc(n1, o1) + lc(n1 - o1, m1), lc(n2, o2) + lc(n2 - o2, m2)
        valid = (hw + 2 * eps <= zeta) & (o1 + m1 <= n1) & (o2 + m2 <= n2)
    return reps, space, left, right, valid


class Meet(_Model):
    """PrimalMeet.cost of the Pulles fork, with k = 1 or k = N rotations.

    cost = reps(p_k(hw) p_np (1 - 1/e)) (bkz + k meet(hw, eps)) with p_k = 1 - (1 - p)^k.
    """

    P_MEET = log(1 - 1 / e)

    def __init__(self, n, logq, h, sigma, binary, k):
        density = h / n
        super().__init__(n, logq, h, sigma, density - density ** 2 if binary else density)
        self.binary, self.k = binary, k
        self.zetas = range(1, n)

    def dim(self, zeta, beta):
        nz = self.n - zeta
        return np.maximum(beta, np.ceil(np.sqrt(nz * self.lnq / np.log(delta(beta)))))

    def bounds(self, zeta, limit):
        n, h, k = self.n, self.h, self.k
        hws = np.arange(0, min(h, zeta) + 1, 2, dtype=float)
        hws = hws[h - hws <= n - zeta]
        lp = lc(zeta, hws) + lc(n - zeta, h - hws) - lc(n, h)
        lpk = log1mexp(k * np.log1p(-np.exp(np.minimum(lp, -1e-300)))) + self.P_MEET
        keep = ln_reps_lower(lpk) + GATES[0] < limit
        hws, lp, lpk = hws[keep], lp[keep], lpk[keep]
        eps = np.arange(1, EPS_MAX + 1)
        reps, space, left, right, valid = meet_counts(zeta, hws[:, None], eps, self.binary)
        runtime = LN2 + np.logaddexp(np.logaddexp(left, right), space - reps)
        c0 = np.where(valid, runtime - 2 * (left + right - space), np.inf)
        s = log(k) + np.min(c0, axis=1, initial=np.inf)
        self._search = hws, lp, lpk, space, c0, s
        keep = s < limit
        betas = BETAS[GATES < limit]
        if not keep.any() or not betas.size:
            return None
        d = self.dim(zeta, betas)
        norms, fits = self.tail(zeta, betas, d)
        x = 2.0 ** norms / self.sigma
        up = STRIDE * np.sum(np.where(fits, np.log(erf(x / sqrt(8.0))), 0), axis=1)
        # meet >= c0 + 2 ln(dim_babai) - ln p_adm, where:
        # p_adm is at most its product over the last vectors times the factor of the 1000th one,
        # which stands for the d - 1000 others (fast=1000).
        rest = _ln_mitm(2.0 ** self.norms(zeta, betas, d, d - 1000) * sqrt(0.5) / self.sigma)
        adm = STRIDE * np.sum(np.where(fits, _ln_mitm(x * sqrt(0.5)), 0), axis=1)
        adm += np.maximum(d - 1000, 0) * rest
        # Babai runs on the last vectors until the sum of ln c_j exceeds the level-1 space, with
        # ln c_j <= alpha + slope j for j counted from the end, so on at least j1 + m vectors.
        alpha = self.norms(zeta, betas, d, d - 1) * LN2 - log(12 * self.sigma)
        slope = 2 * np.log(delta(betas))
        j1 = np.maximum(0, np.ceil(-alpha / slope))
        g = (alpha + slope * j1 - slope / 2)[:, None]
        smin = np.min(np.where(np.isfinite(c0), space, np.inf), axis=1)[keep]
        m = (np.sqrt(g * g + 2 * slope[:, None] * smin) - g) / slope[:, None]
        dimb = np.clip(j1[:, None] + np.floor(m) - 1, 1, d[:, None])
        meet = s[keep] + 2 * np.log(dimb) - adm[:, None]
        return betas, _bound(lpk[keep], meet, up, ln_bkz(betas, d))

    def evaluate(self, zeta, beta, limit):
        hws, lp, lpk, space, c0, s = self._search
        d = int(self.dim(zeta, beta))
        bkz = float(ln_bkz(beta, d))
        sig, bucket = self.sigma, 144 * self.sigma ** 2  # (12 sigma)^2
        # Profile from the last vector: Babai factors until erf is 1.0, and bucket factors c_j
        # until their product exceeds the largest level-1 space.
        smax = float(np.max(np.where(np.isfinite(c0), space, 0.0)))
        a, step = float(self.norms(zeta, beta, d, d - 1)), 2 * float(np.log2(delta(beta)))
        j_np = int(max(0, ceil((log(6.5 * sig * sqrt(8.0), 2) - a) / step))) + 1
        j0 = int(max(0, ceil((log(24 * sig, 2) - a) / step)))
        extra = 256
        while True:
            size = min(d, max(1000, j_np, j0 + extra))
            r = 2.0 ** (2 * (a + step * np.arange(size)))
            ok = r >= 4 * bucket
            c = np.floor(np.sqrt(r[ok] / bucket))
            cum_lnc = np.cumsum(np.log(c))
            if size == d or (cum_lnc.size and cum_lnc[-1] > smax):
                break
            extra *= 2
        log_pnp = float(np.sum(np.log(erf(np.sqrt(r[:j_np] / 8.0) / sig))))
        ls = _ln_mitm(np.sqrt(0.5 * r) / sig)
        # mitm_babai_probability with fast=1000: the 1000th factor from the end stands for the rest.
        log_padm = float(np.sum(ls[:1000]))
        if d > 1000:
            log_padm += (d - 1000) * float(ls[999])
        cum_adj = np.cumsum(_ln_mitm(np.sqrt(0.5 * r[ok]) / c / sig) - ls[ok])
        first = int(np.argmax(ok)) if ok.any() else size
        if cum_lnc.size:
            idx = np.minimum(np.searchsorted(cum_lnc, space, side="right"), cum_lnc.size - 1)
            dimb = np.where(cum_lnc[idx] > space, first + idx + 1, d)
            adj = cum_adj[idx]
        else:
            dimb, adj = np.full(space.shape, d), 0.0
        meet = c0 + 2 * np.log(dimb) - (log_padm + adj)
        total = ln_reps(lpk[:, None] + log_pnp) + np.logaddexp(bkz, log(self.k) + meet)
        total = np.where(np.isfinite(c0), np.nan_to_num(total, nan=np.inf), np.inf)
        i, j = np.unravel_index(int(np.argmin(total)), total.shape)
        if not total[i, j] < limit:
            return None
        point = dict(zeta=zeta, beta=beta, hw=int(hws[i]), eps=int(j) + 1, p=float(np.exp(lp[i])))
        return float(total[i, j]), point


def _ln_mitm(x):
    """ln of the Son-Cheon factor, stable for all x > 0."""
    small = x < 1.0
    xs, xl = np.where(small, x, 1.0), np.where(small, 1.0, x)
    direct = np.log(erf(xs) + np.expm1(-xs * xs) / (xs * sqrt(pi)))
    tail = np.log1p(-(erfc(xl) - np.expm1(-xl * xl) / (xl * sqrt(pi))))
    return np.where(small, direct, tail)


# ln of the volume of the unit ball in dimension i, and sampled projection dimensions.
_BALL = np.arange(4200) / 2.0 * log(pi) - gammaln(np.arange(4200) / 2.0 + 1)
_SAMPLES = np.unique(np.geomspace(1, 4096, 96).astype(int))


class Tab(_Model):
    """RotPrimalHybrid.cost of TabOg, with d fixed by its formula (optimize_d=False).

    cost = reps(hit(hw) p_babai p_mitm) (bkz + unit ssf(N S(hw))) with N = n rotations,
    S(hw) the guesses of weight at most hw and hit(hw) = 1 - (1 - p(hw))^N.
    """

    def __init__(self, n, logq, secret, sigma, babai, mitm, heuristic):
        h = secret.h
        mean, density = (secret.positive - secret.negative) / n, h / n
        super().__init__(n, logq, h, sigma, density - mean ** 2)
        self.base = 1 if secret.positive == 0 or secret.negative == 0 else 2
        self.babai, self.mitm, self.heuristic = babai, mitm, heuristic
        self.zetas = range(0, n)

    def dim(self, zeta, beta):
        nz = self.n - zeta
        return np.maximum(beta, np.ceil(np.sqrt(nz * (self.lnq - self.lnxi) / np.log(delta(beta)))))

    def search(self, zeta):
        """(hw, ln ssf(N S(hw)), ln hit(hw), ln p(hw)) for every admissible hw."""
        if zeta == 0:
            zero = np.zeros(1)
            return zero, zero, zero, zero
        n, h = self.n, self.h
        w = np.arange(max(0, zeta - n + h), min(h, zeta) + 1, dtype=float)
        ls = np.logaddexp.accumulate(lc(zeta, w) + w * log(self.base)) + log(n)
        lp = np.minimum(np.logaddexp.accumulate(lc(n - h, zeta - w) + lc(h, w) - lc(n, zeta)), 0.0)
        lhit = log1mexp(n * log1mexp(np.minimum(lp, -1e-300)))
        if self.mitm:
            ls = ls / 2 + (log(n) / 2 if self.heuristic == "estimator" else 0.0)
        return w, ls, lhit, lp

    def projected(self, zeta, beta, d, i):
        """Whether the error is the shortest vector in the projection on b_i, ..., b_(d-1)."""
        nz, sig = self.n - zeta, self.sigma
        lv = (d - nz) * self.lnq + nz * self.lnxi
        nn = d - i + 1
        lpv = (d - i) / d * lv - i * (d - i) * np.log(delta(beta))
        return (2 * lpv + 2 * log(sig) - 2 * _BALL[nn.astype(int)]) / nn < np.log(sig ** 2 * nn)

    def svp_dim(self, zeta, beta, d):
        """TabOg's svp_dimension: one more than the first projection where the error is shortest."""
        i = np.arange(d - 1754 if d > 4096 else 0, d)
        ok = self.projected(zeta, beta, d, i)
        return int(d - i[np.argmax(ok)] + 2) if ok.any() else 2

    def ln_babai(self, zeta, beta, d, k, tail=None):
        """ln of the Babai probability over the first k vectors, or over their last `tail` only."""
        if k <= 0:
            return 0.0
        half = log(4 * k * self.sigma ** 2, 2) / 2
        step = 2 * float(np.log2(delta(beta)))
        # Factors are exactly 1 before start, where |b_i*| >= 2 sqrt(k) sigma.
        start = max(0, int((float(self.norms(zeta, beta, d, 0)) - half) / step) - 1)
        i = np.arange(start if tail is None else max(start, k - tail), k)
        y = 2.0 ** (2 * (self.norms(zeta, beta, d, i) - half))
        return float(np.sum(np.log(betainc(0.5, (k - 1) / 2.0, y[y < 1]))))

    def bounds(self, zeta, limit):
        w, ls, lhit, lp = self._search = self.search(zeta)
        front = _front(lhit, ls)
        front = front[(ls[front] < limit) & (ln_reps_lower(lhit[front]) < limit)]
        betas = BETAS[GATES < limit]
        if not front.size or not betas.size:
            return None
        d = self.dim(zeta, betas)
        up = 0.0
        if self.babai:
            unit = 2 * np.log(d)
            norms, fits = self.tail(zeta, betas, d)
            y = 2.0 ** (2 * norms - np.log2(4 * d * self.sigma ** 2)[:, None])
            babai = fits & (y < 1)  # Babai factors are exactly 1 elsewhere
            ln = np.zeros(y.shape)
            b = np.broadcast_to((d[:, None] - 1) / 2, y.shape)
            ln[babai] = np.log(betainc(0.5, b[babai], y[babai]))
            if self.mitm and zeta > 0:
                ln += np.where(fits, _ln_mitm(2.0 ** norms * sqrt(0.5) / self.sigma), 0)
            up = STRIDE * np.sum(ln, axis=1)
        else:
            # The SVP call costs at least ln_bkz(sd, sd), non-decreasing in sd >= 40, and sd is
            # at least t + 2 for every sampled t = d - i where svp_dim's scan would stop at i.
            i = d[:, None] - _SAMPLES
            ok = self.projected(zeta, betas[:, None], d[:, None], i)
            ok &= i >= np.where(d > 4096, d - 1754, 0)[:, None]
            sd = np.max(np.where(ok, _SAMPLES + 2, 2), axis=1)
            unit = np.where(sd >= 40, ln_bkz(sd, sd), 0.0)
        cost = np.asarray(unit)[..., None] + ls[front]
        return betas, _bound(lhit[front], cost, up, ln_bkz(betas, d))

    def evaluate(self, zeta, beta, limit):
        w, ls, lhit, lp = self._search
        d = int(self.dim(zeta, beta))
        bkz, unit, k = float(ln_bkz(beta, d)), 2 * log(d), d
        if not self.babai:
            sd = self.svp_dim(zeta, beta, d)
            if sd - 1 > d:
                return None
            k = d - sd + 1
            unit = float(np.logaddexp(ln_bkz(sd, sd), 2 * log(max(k, 1))))
            if np.min(self._costs(bkz, unit, self.ln_babai(zeta, beta, d, k, TAIL))) >= limit:
                return None
        lpp = self.ln_babai(zeta, beta, d, k)
        if self.mitm and zeta > 0:
            x = 2.0 ** self.norms(zeta, beta, d, np.arange(d)) * sqrt(0.5) / self.sigma
            lpp += float(np.sum(_ln_mitm(x)))
        total = self._costs(bkz, unit, lpp)
        i = int(np.argmin(total))
        if not total[i] < limit:
            return None
        return float(total[i]), dict(zeta=zeta, beta=beta, hw=int(w[i]), p=float(np.exp(lp[i])))

    def _costs(self, bkz, unit, lpp):
        w, ls, lhit, lp = self._search
        total = ln_reps(lhit + lpp) + np.logaddexp(bkz, unit + ls)
        return np.where(np.isfinite(lhit + lpp), np.nan_to_num(total, nan=np.inf), np.inf)
