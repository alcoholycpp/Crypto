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


    

AttackResult StatisticalAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{
    /**
     * STATISTICAL RANDOMNESS (Chi-Squared)
     *
     * Theory:
     *      Encrypt many random plaintexts under a fixed key.
     *      Compute χ² over the 256-bucket histogram of each output byte.
     *      Under a uniform distribution, χ² ≈ 255 (degrees of freedom = 255).
     *      A p-value < 0.05 indicates statistically significant non-uniformity.
     *
     * Score:
     *      Worst p-value across all output bytes, mapped to [0,100].
     *      A low p-value means the output is non-uniformly distributed →
     *      the cipher leaks structure.
     */

    const int N     = cfg.statSamples;
    const int KEYS  = 4;   // Test a few keys

    double worstPValue  = 1.0;
    double worstChi2    = 0.0;
    int    worstByte    = 0;

    std::vector<uint8_t> P(blockSize), C(blockSize), key(keySize);

    std::ostringstream details;
    details << std::fixed << std::setprecision(4);

    for (int ki = 0; ki < KEYS; ++ki) {
        RandBytes(key.data(), keySize);

        // Histogram per output byte
        std::vector<std::array<int,256>> hists(blockSize);
        for (auto& h : hists) h.fill(0);

        for (int t = 0; t < N; ++t) {
            RandBytes(P.data(), blockSize);
            std::copy(P.begin(), P.end(), C.begin());
            cipher(C.data(), key.data());
            for (int b = 0; b < blockSize; ++b)
                hists[b][C[b]]++;
        }

        for (int b = 0; b < blockSize; ++b) {
            double chi2   = ChiSquared(hists[b].data(), N);
            double pvalue = Chi2pvalue(chi2);

            details << "  Key#" << ki << " byte[" << b << "]:"
                    << "  χ²=" << chi2
                    << "  p=" << pvalue << "\n";

            if (pvalue < worstPValue) {
                worstPValue = pvalue;
                worstChi2   = chi2;
                worstByte   = b;
            }
        }
    }

    // Score: p ≥ 0.05 → 100; p = 0 → 0
    // Smooth: score = 100 × clamp(p / 0.05, 0, 1)
    double score = 100.0 * std::min(1.0, worstPValue / 0.05);

    std::ostringstream fullDetails;
    fullDetails << "Samples: " << N << "  |  Keys tested: " << KEYS << "\n"
                << "Worst-case: byte[" << worstByte << "]"
                << "  χ²=" << std::fixed << std::setprecision(2) << worstChi2
                << "  p=" << std::setprecision(6) << worstPValue
                << "  (threshold p<0.05)\n\n"
                << details.str();

    return {
        "Statistical (Chi-Squared)",
        score,
        VerdictStr(score),
        fullDetails.str()
    };
}



}