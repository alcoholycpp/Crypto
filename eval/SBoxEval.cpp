//   S-box:  new_arr[i] = sbox[old_arr[i]];      (substitution: value -> value)

#include <cstdint>
#include <cstdio>
#include <vector>
#include <algorithm>
#include <cmath>
#include <numeric>

#include "Utils.h"

// ============================================================================
// S-BOX EVALUATION
// ============================================================================
//
// We model the S-box as a vectorial Boolean function S: {0,1}^n -> {0,1}^m
//   n = log2(size)                 (must be a power of two to do bit-level
//                                   analysis; size = 2^n inputs)
//   m = bits needed to represent max(sbox[x]) over all x
//         (so a DES-style 6->4 S-box with size=64 and values in [0,15]
//          is correctly detected as n=6, m=4)


namespace sbox_eval {

struct SBoxParams {
    int n = 0;   // input bit width
    int m = 0;   // output bit width
    bool valid = false;
};

inline SBoxParams DeriveParams(const uint8_t sbox[], int size) {
    SBoxParams p;
    p.n = bitutils::ExactLog2(size);
    if (p.n <= 0) { p.valid = false; return p; }
    uint8_t maxVal = 0;
    for (int i = 0; i < size; i++) maxVal = std::max(maxVal, sbox[i]);
    p.m = bitutils::BitsNeeded(maxVal);
    p.valid = true;
    return p;
}

// ---- Balance / bijectivity --------------------------------------------

// Returns true if every value in [0, size) appears exactly once (a true
// permutation of the input space). Meaningful for "square" boxes (n == m)
// used in cipher rounds that must be invertible (AES, Serpent, etc.).
inline bool IsBijective(const uint8_t sbox[], int size) {
    std::vector<int> seen(size, 0);
    for (int i = 0; i < size; i++) {
        if (sbox[i] >= size) return false;
        seen[sbox[i]]++;
    }
    for (int c : seen) if (c != 1) return false;
    return true;
}

// For compressing S-boxes (m < n, e.g. DES 6->4), bijectivity is impossible;
// instead the relevant property is *balance*: every output value should
// occur the same number of times (size / 2^m) so the output isn't
// statistically skewed. Returns the max deviation from perfectly even use,
// as a fraction of the ideal count (0.0 = perfectly balanced).
inline double BalanceDeviation(const uint8_t sbox[], int size, int m) {
    int outRange = 1 << m;
    std::vector<int> hist(outRange, 0);
    for (int i = 0; i < size; i++) hist[sbox[i]]++;
    double ideal = static_cast<double>(size) / outRange;
    double maxDev = 0.0;
    for (int c : hist) maxDev = std::max(maxDev, std::fabs(c - ideal) / ideal);
    return maxDev;
}

// ---- Differential Distribution Table / Differential Uniformity --------

// table[dx][dy] = #{ x : S(x ^ dx) ^ S(x) == dy }
// Returns the differential uniformity DU = max over dx != 0 of the table
// (the single most-probable nonzero input-difference -> output-difference
// transition count). Lower is better.
inline int DifferentialUniformity(const uint8_t sbox[], int size,
                                   std::vector<std::vector<int>>* tableOut = nullptr) {
    int outRange = 1;
    for (int i = 0; i < size; i++) outRange = std::max(outRange, (int)sbox[i] + 1);
    std::vector<std::vector<int>> table(size, std::vector<int>(outRange, 0));
    for (int dx = 0; dx < size; dx++) {
        for (int x = 0; x < size; x++) {
            int dy = sbox[x ^ dx] ^ sbox[x];
            table[dx][dy]++;
        }
    }
    int du = 0;
    for (int dx = 1; dx < size; dx++)
        for (int dy = 0; dy < outRange; dy++)
            du = std::max(du, table[dx][dy]);
    if (tableOut) *tableOut = std::move(table);
    return du;
}

// ---- Nonlinearity via Walsh-Hadamard Transform -------------------------

// In-place fast Walsh-Hadamard transform on a +-1 valued array of length 2^n.
inline void FWHT(std::vector<int>& f) {
    int len = (int)f.size();
    for (int blockLen = 1; blockLen < len; blockLen <<= 1) {
        for (int i = 0; i < len; i += (blockLen << 1)) {
            for (int j = i; j < i + blockLen; j++) {
                int u = f[j], v = f[j + blockLen];
                f[j] = u + v;
                f[j + blockLen] = u - v;
            }
        }
    }
}

// Computes the nonlinearity NL(S) and the maximum linear bias.
//   NL(S) = 2^(n-1) - (1/2) * max_{b!=0, a} |W_{f_b}(a)|
// where f_b(x) = parity(b . S(x)) ranges over every nonzero linear
// combination of output bits ("component function"), and W is its Walsh
// spectrum. Larger NL (closer to the bent-function bound) means the S-box
// is harder to approximate linearly.
struct LinearResult {
    int nonlinearity = 0;
    double maxBias = 0.0;     // max |W(a,b)| / 2^n   (deviation from 1/2 probability)
    int worstA = 0, worstB = 0;
};

inline LinearResult Nonlinearity(const uint8_t sbox[], int size, int n, int m) {
    LinearResult res;
    int maxAbsW = 0;
    for (int b = 1; b < (1 << m); b++) {
        std::vector<int> f(size);
        for (int x = 0; x < size; x++) {
            int bit = bitutils::Parity(b & sbox[x]);
            f[x] = bit == 0 ? 1 : -1;
        }
        FWHT(f);
        for (int a = 0; a < size; a++) {
            int absW = std::abs(f[a]);
            if (absW > maxAbsW) { maxAbsW = absW; res.worstA = a; res.worstB = b; }
        }
    }
    res.nonlinearity = (1 << (n - 1)) - maxAbsW / 2;
    res.maxBias = static_cast<double>(maxAbsW) / (1 << (n + 1));
    return res;
}

// ---- Strict Avalanche Criterion (SAC) ----------------------------------

// P(i,j) = Pr_x[ bit_j(S(x)) != bit_j(S(x ^ e_i)) ]
// Ideal value for every (input bit i, output bit j) pair is exactly 0.5:
// flipping one input bit should flip each output bit with 50% probability.
struct SACResult {
    std::vector<std::vector<double>> prob; // prob[i][j]
    double avgDeviation = 0.0;
    double maxDeviation = 0.0;
};

inline SACResult StrictAvalancheCriterion(const uint8_t sbox[], int size, int n, int m) {
    SACResult res;
    res.prob.assign(n, std::vector<double>(m, 0.0));
    double sumDev = 0.0;
    int count = 0;
    for (int i = 0; i < n; i++) {
        for (int x = 0; x < size; x++) {
            int y1 = sbox[x];
            int y2 = sbox[x ^ (1 << i)];
            int diff = y1 ^ y2;
            for (int j = 0; j < m; j++) {
                if ((diff >> j) & 1) res.prob[i][j] += 1.0;
            }
        }
        for (int j = 0; j < m; j++) {
            res.prob[i][j] /= size;
            double dev = std::fabs(res.prob[i][j] - 0.5);
            sumDev += dev;
            res.maxDeviation = std::max(res.maxDeviation, dev);
            count++;
        }
    }
    res.avgDeviation = sumDev / count;
    return res;
}

// ---- Bit Independence Criterion (BIC) ----------------------------------

// For each flipped input bit i, the avalanche vector Y(x) = S(x) ^ S(x^e_i)
// should have pairwise-independent output bits. We estimate the correlation
// between output bits j and k of Y over all x using a +-1 encoding; ideal
// correlation is 0.
inline double BitIndependenceCriterion(const uint8_t sbox[], int size, int n, int m) {
    double sumAbsCorr = 0.0;
    int pairCount = 0;
    for (int i = 0; i < n; i++) {
        std::vector<int> Y(size);
        for (int x = 0; x < size; x++) Y[x] = sbox[x] ^ sbox[x ^ (1 << i)];
        for (int j = 0; j < m; j++) {
            for (int k = j + 1; k < m; k++) {
                long long corrSum = 0;
                for (int x = 0; x < size; x++) {
                    int uj = ((Y[x] >> j) & 1) ? -1 : 1;
                    int uk = ((Y[x] >> k) & 1) ? -1 : 1;
                    corrSum += uj * uk;
                }
                double corr = static_cast<double>(corrSum) / size;
                sumAbsCorr += std::fabs(corr);
                pairCount++;
            }
        }
    }
    return pairCount ? sumAbsCorr / pairCount : 0.0;
}

// ---- Algebraic degree ----------------------------------------------------

// Computes the Algebraic Normal Form (ANF) coefficients of a single Boolean
// function given as a 0/1 truth table of length 2^n, via the in-place
// Mobius transform, then returns its algebraic degree (max popcount of a
// monomial with a nonzero coefficient).
inline int BooleanDegree(std::vector<uint8_t> truthTable, int n) {
    int size = (int)truthTable.size();
    for (int i = 0; i < n; i++) {
        for (int x = 0; x < size; x++) {
            if (x & (1 << i)) truthTable[x] ^= truthTable[x ^ (1 << i)];
        }
    }
    int degree = 0;
    for (int u = 0; u < size; u++) {
        if (truthTable[u]) degree = std::max(degree, bitutils::PopCount(u));
    }
    return degree;
}

// The algebraic degree of the whole S-box is the minimum degree over every
// nonzero component function f_b(x) = parity(b . S(x)). This is the
// "weakest" linear combination of output bits and bounds resistance to
// higher-order differential / algebraic attacks; ideally close to n-1.
inline int AlgebraicDegree(const uint8_t sbox[], int size, int n, int m) {
    int minDeg = n; // can't exceed n
    for (int b = 1; b < (1 << m); b++) {
        std::vector<uint8_t> tt(size);
        for (int x = 0; x < size; x++) tt[x] = (uint8_t)bitutils::Parity(b & sbox[x]);
        minDeg = std::min(minDeg, BooleanDegree(tt, n));
    }
    return minDeg;
}

// ---- Fixed points (only meaningful for square boxes, n == m) ----------

inline void FixedPointStats(const uint8_t sbox[], int size, int n, int m,
                             int* fixedPoints, int* oppositeFixedPoints) {
    *fixedPoints = 0;
    *oppositeFixedPoints = 0;
    if (n != m) return; // domain/codomain widths differ, concept doesn't apply
    int mask = size - 1;
    for (int x = 0; x < size; x++) {
        if (sbox[x] == x) (*fixedPoints)++;
        if (sbox[x] == (x ^ mask)) (*oppositeFixedPoints)++;
    }
}

} // namespace sbox_eval

// Main entry point requested by the interface.
void EvaluateSBox(const uint8_t sbox[], int size) {
    using namespace sbox_eval;
    std::printf("================ S-BOX CRYPTANALYTIC EVALUATION ================\n");
    std::printf("Size: %d entries\n", size);

    SBoxParams p = DeriveParams(sbox, size);
    if (!p.valid) {
        std::printf("ERROR: size=%d is not a power of two; cannot perform\n", size);
        std::printf("bit-level Boolean function analysis on this table.\n");
        std::printf("=================================================================\n");
        return;
    }
    std::printf("Inferred input width n = %d bits, output width m = %d bits\n", p.n, p.m);
    std::printf("(n=m would be a 'square' box; n!=m indicates an expanding/\n");
    std::printf(" compressing S-box, e.g. DES's 6-in/4-out boxes use n=6, m=4)\n\n");

    // Balance / bijectivity
    std::printf("-- Balance / Bijectivity --\n");
    if (p.n == p.m) {
        bool bij = IsBijective(sbox, size);
        std::printf("Bijective (permutation of [0,%d)): %s\n", size, bij ? "YES" : "NO");
        if (!bij) std::printf("  WARNING: a square S-box that is not bijective is not\n"
                               "  invertible and unsuitable for use in an SPN round function.\n");
    } else {
        double dev = BalanceDeviation(sbox, size, p.m);
        std::printf("Output balance deviation from ideal: %.4f (0.0 = perfectly even use\n", dev);
        std::printf("of all %d output values; large values indicate statistical skew)\n", 1 << p.m);
    }

    // Differential uniformity
    std::printf("\n-- Differential Uniformity (resists differential cryptanalysis) --\n");
    int du = DifferentialUniformity(sbox, size);
    double dp = static_cast<double>(du) / size;
    std::printf("Differential Uniformity (DU): %d   (max differential probability ~ %.6f)\n", du, dp);
    if (du <= 2) std::printf("  Verdict: EXCELLENT (Almost Perfect Nonlinear, optimal for even-degree fields)\n");
    else if (du <= 4) std::printf("  Verdict: VERY GOOD (matches AES S-box level, DU=4)\n");
    else if (du <= 8) std::printf("  Verdict: ACCEPTABLE\n");
    else if (du <= 16) std::printf("  Verdict: WEAK (comparable to legacy DES S-boxes)\n");
    else std::printf("  Verdict: POOR - significant differential bias\n");

    // Nonlinearity
    std::printf("\n-- Nonlinearity (resists linear cryptanalysis) --\n");
    LinearResult lr = Nonlinearity(sbox, size, p.n, p.m);
    int bentBound = (p.n % 2 == 0) ? (1 << (p.n - 1)) - (1 << (p.n / 2 - 1)) : -1;
    std::printf("Nonlinearity NL: %d  (max linear bias: %.6f, at a=%d,b=%d)\n",
                lr.nonlinearity, lr.maxBias, lr.worstA, lr.worstB);
    if (bentBound > 0)
        std::printf("Theoretical bent-function bound for n=%d: %d (%.1f%% of bound achieved)\n",
                    p.n, bentBound, 100.0 * lr.nonlinearity / bentBound);

    // SAC
    std::printf("\n-- Strict Avalanche Criterion (diffusion quality) --\n");
    SACResult sac = StrictAvalancheCriterion(sbox, size, p.n, p.m);
    std::printf("Average deviation from ideal 0.5 flip probability: %.4f\n", sac.avgDeviation);
    std::printf("Maximum deviation: %.4f\n", sac.maxDeviation);
    if (sac.maxDeviation < 0.05) std::printf("  Verdict: GOOD avalanche behaviour\n");
    else if (sac.maxDeviation < 0.15) std::printf("  Verdict: ACCEPTABLE\n");
    else std::printf("  Verdict: POOR - some bit pairs show strong correlation\n");

    // BIC
    std::printf("\n-- Bit Independence Criterion --\n");
    double bic = BitIndependenceCriterion(sbox, size, p.n, p.m);
    std::printf("Average |correlation| between output-bit avalanche pairs: %.4f\n", bic);
    std::printf("(closer to 0.0 is better; indicates output bits flip independently)\n");

    // Algebraic degree
    std::printf("\n-- Algebraic Degree (resists higher-order/algebraic attacks) --\n");
    int deg = AlgebraicDegree(sbox, size, p.n, p.m);
    std::printf("Minimum algebraic degree over all component functions: %d (max possible: %d)\n",
                deg, p.n - 1);

    // Fixed points
    std::printf("\n-- Fixed Points --\n");
    int fp = 0, ofp = 0;
    FixedPointStats(sbox, size, p.n, p.m, &fp, &ofp);
    if (p.n == p.m) {
        std::printf("Fixed points (S(x)=x): %d\n", fp);
        std::printf("Opposite fixed points (S(x)=~x): %d\n", ofp);
        if (fp > 0 || ofp > 0)
            std::printf("  Note: nonzero counts are a minor design weakness avoided in modern ciphers (e.g. AES).\n");
    } else {
        std::printf("Not applicable (input width %d != output width %d).\n", p.n, p.m);
    }

    std::printf("=================================================================\n");
}
