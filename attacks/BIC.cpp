#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include "Utils.h"
#include "Attacks.h"



namespace CipherAttacks{



    
// ─── 5. Bit Independence Criterion ───────────────────────────────────────────
//
//
AttackResult BicAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{

    /**
     * BIT INDEPENDENCE CRITERION
     *
     * Theory:
     *      For a fixed input bit flip i, output bits j and k should change
     *      independently.  The BIC measures the correlation coefficient between
     *      Δout[j] and Δout[k] across all (j,k) pairs and all input bits.
     *      Ideal correlation is 0.
     *
     * Score:
     *      max_corr = max over all pairs and flips
     *      score    = 100 × max(0, 1 − max_corr / threshold)
     *  For each input bit flip i, measure the pairwise correlation between
     *      output bits j and k:
     *          corr(j,k|i) = E[Δout_j · Δout_k] − E[Δout_j]·E[Δout_k]
     *      where Δout_b = (C_b ⊕ C'_b) is 1 if bit b flipped, 0 otherwise.
     *
     * BIC is satisfied when |corr| ≈ 0 for all (i, j, k) with j≠k.
     * We restrict to a subset of bit pairs for efficiency.
     */


    const int N      = cfg.bicSamples;
    const int inBits = blockSize * 8;
    const int outBits= blockSize * 8;

    // To keep O(in²) tractable, cap at 32 input bits and 16 output bits
    int testInBits  = std::min(inBits,  32);
    int testOutBits = std::min(outBits, 16);

    double maxCorr  = 0.0;
    double sumCorr  = 0.0;
    int    numPairs = 0;

    std::vector<uint8_t> P(blockSize), Pp(blockSize);
    std::vector<uint8_t> C(blockSize), Cp(blockSize);
    std::vector<uint8_t> key(keySize), diff(blockSize);

    for (int ib = 0; ib < testInBits; ++ib) {
        // Collect flip vectors for all output bits across N samples
        // flipBit[ob][t] = 1 if output bit ob flipped on trial t
        std::vector<std::vector<int>> flipBit(testOutBits, std::vector<int>(N, 0));

        RandBytes(key.data(), keySize);

        for (int t = 0; t < N; ++t) {
            RandBytes(P.data(), blockSize);
            std::copy(P.begin(),  P.end(),  C.begin());
            std::copy(P.begin(),  P.end(),  Pp.begin());
            Pp[ib / 8] ^= (1u << (ib % 8));
            std::copy(Pp.begin(), Pp.end(), Cp.begin());

            cipher(C.data(),  key.data());
            cipher(Cp.data(), key.data());
            XorBufs(diff.data(), C.data(), Cp.data(), blockSize);

            for (int ob = 0; ob < testOutBits; ++ob)
                flipBit[ob][t] = (diff[ob/8] >> (ob%8)) & 1;
        }

        // Compute pairwise correlation for (j, k) pairs
        for (int j = 0; j < testOutBits; ++j) {
            double Ej  = 0.0;
            for (int t = 0; t < N; ++t) Ej += flipBit[j][t];
            Ej /= N;

            for (int k = j + 1; k < testOutBits; ++k) {
                double Ek  = 0.0;
                double Ejk = 0.0;
                for (int t = 0; t < N; ++t) {
                    Ek  += flipBit[k][t];
                    Ejk += flipBit[j][t] * flipBit[k][t];
                }
                Ek  /= N;
                Ejk /= N;

                double corr = std::abs(Ejk - Ej * Ek);
                // Normalize by std deviations (Pearson)
                double sj = std::sqrt(Ej * (1.0 - Ej));
                double sk = std::sqrt(Ek * (1.0 - Ek));
                if (sj > 1e-9 && sk > 1e-9)
                    corr /= (sj * sk);

                maxCorr  = std::max(maxCorr, corr);
                sumCorr += corr;
                numPairs++;
            }
        }
    }

    double meanCorr = (numPairs > 0) ? sumCorr / numPairs : 0.0;

    std::ostringstream details;
    details << std::fixed << std::setprecision(4)
            << "Samples: " << N << "  |  Input bits tested: " << testInBits
            << "  Output bits: " << testOutBits << "\n"
            << "Max |Pearson correlation|: " << maxCorr << "  (ideal=0)\n"
            << "Mean |correlation|: " << meanCorr << "\n";

    // Threshold: correlation ≥ 0.10 (10%) is notable; ≥ 0.5 is severe
    const double threshold = 0.50;
    double score = 100.0 * std::max(0.0, 1.0 - maxCorr / threshold);

    return {
        "Bit Independence Criterion",
        score,
        VerdictStr(score),
        details.str()
    };
}



}