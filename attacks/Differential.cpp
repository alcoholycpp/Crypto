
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
namespace CipherAttacks {


AttackResult DifferentialAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{
    /**
     * DIFFERENTIAL CRYPTANALYSIS
     *
     * Theory:
     *   Choose a fixed input difference  ΔP = P ⊕ P'.
     *   Encrypt both P and P' under the same key.
     *   Observe the output difference  ΔC = C ⊕ C'.
     *   For a random permutation, each ΔC value has probability 2^{-n}.
     *   A cipher leaks structure when certain ΔC values occur with much higher
     *   probability — called a "differential characteristic".
     *
     * Score:
     *   max_bias = max_{ΔC} P(ΔC | ΔP) − 2^{-n}
     *   score    = 100 × max(0, 1 − max_bias / threshold)
     * For each trial:
     *   1. Pick random plaintext P and fixed difference mask ΔP (one active byte).
     *   2. Compute P' = P ⊕ ΔP.
     *   3. Encrypt both under the same random key → C, C'.
     *   4. Record ΔC = C ⊕ C' (compressed to a 32-bit hash to keep memory tractable).
     *   Build a histogram of ΔC values.
     *   Maximum observed probability vs. expected uniform probability gives the bias.
     * Interpretation:
     *   max_prob ≈ 1/N → cipher looks random (good)
     *   max_prob >> 1/N → strong differential characteristic (bad)

     */


    const int N = cfg.diffSamples;

    // We test several input differences; worst-case bias wins
    // Differences: single-byte active (byte 0, byte 1, ..., min(blockSize,4))
    // plus a "all-ones" difference
    std::vector<std::vector<uint8_t>> inputDiffs;
    for (int b = 0; b < std::min(blockSize, 4); ++b) {
        std::vector<uint8_t> d(blockSize, 0);
        d[b] = 0x80;   
        inputDiffs.push_back(d);
        d[b] = 0x01;
        inputDiffs.push_back(d);
    }
    {
        std::vector<uint8_t> d(blockSize, 0xFF);
        inputDiffs.push_back(d);
    }

    double worstBias = 0.0;
    std::ostringstream details;
    details << std::fixed << std::setprecision(6);

    for (const auto& diff : inputDiffs) {
        
        std::map<uint32_t, int> hist;

        std::vector<uint8_t> P(blockSize), Pp(blockSize);
        std::vector<uint8_t> C(blockSize), Cp(blockSize);
        std::vector<uint8_t> key(keySize);
        std::vector<uint8_t> dC(blockSize);

        for (int t = 0; t < N; ++t) {
            RandBytes(P.data(),   blockSize);
            RandBytes(key.data(), keySize);
            XorBufs(Pp.data(), P.data(), diff.data(), blockSize);

            std::copy(P.begin(),  P.end(),  C.begin());
            std::copy(Pp.begin(), Pp.end(), Cp.begin());

            cipher(C.data(),  key.data());
            cipher(Cp.data(), key.data());

            XorBufs(dC.data(), C.data(), Cp.data(), blockSize);

            // Compress dC to a 32-bit hash (FNV-1a)
            uint32_t h = 2166136261u;
            for (int i = 0; i < blockSize; ++i) {
                h ^= dC[i];
                h *= 16777619u;
            }
            hist[h]++;
        }

        // Find maximum observed probability
        int maxCount = 0;
        for (auto& [h, c] : hist)
            maxCount = std::max(maxCount, c);

        double maxProb   = static_cast<double>(maxCount) / N;
        double expected  = 1.0 / std::min(static_cast<double>(hist.size()), 65536.0);
        double bias      = maxProb - expected;

        // Describe which difference we tested
        details << "  ΔP[0]=" << std::hex << (int)diff[0]
                << " → max P(ΔC)=" << std::dec << maxProb
                << "  (expected≈" << expected << ")"
                << "  bias=" << bias << "\n";

        worstBias = std::max(worstBias, bias);
    }

    // Score: ideal bias is 0; a bias of 0.01 (1%) is already very concerning
    // Threshold of 0.005 (0.5%) → score drops to 0 at or above that
    const double threshold = 0.005;
    double score = 100.0 * std::max(0.0, 1.0 - worstBias / threshold);

    std::ostringstream fullDetails;
    fullDetails << "Samples: " << N << "  |  Worst bias: "
                << std::fixed << std::setprecision(6) << worstBias << "\n"
                << details.str();

    return {
        "Differential Cryptanalysis",
        score,
        VerdictStr(score),
        fullDetails.str()
    };
}


} 