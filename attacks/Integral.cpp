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

    
AttackResult IntegralAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{
    /**
     * INTEGRAL / SATURATION ATTACK
     *
     * Theory:
     *   Construct 256 plaintexts that are identical in all bytes except one
     *   "active" byte which takes all 256 values — a Λ-set.
     *   After r rounds, the XOR sum of all 256 ciphertexts in each output byte
     *   should be 0 ("balanced") if the propagation structure is linear enough.
     *   Stronger ciphers make the balanced property disappear after fewer rounds.
     *
     * Score:
     *   Fraction of byte positions that remain balanced, mapped to [0,100].
     */


    const int TRIALS_PER_POS = cfg.integralRounds;

    int   totalTests    = 0;
    int   balancedCount = 0;
    std::ostringstream details;

    std::vector<uint8_t> key(keySize);
    std::vector<std::vector<uint8_t>> plaintexts(256, std::vector<uint8_t>(blockSize));
    std::vector<std::vector<uint8_t>> ciphertexts(256, std::vector<uint8_t>(blockSize));

    for (int activePos = 0; activePos < blockSize; ++activePos) {
        for (int trial = 0; trial < TRIALS_PER_POS; ++trial) {
            RandBytes(key.data(), keySize);

            // Build Λ-set: fill all bytes randomly except activePos
            std::vector<uint8_t> base(blockSize);
            RandBytes(base.data(), blockSize);

            for (int v = 0; v < 256; ++v) {
                std::copy(base.begin(), base.end(), plaintexts[v].begin());
                plaintexts[v][activePos] = static_cast<uint8_t>(v);
                std::copy(plaintexts[v].begin(), plaintexts[v].end(),
                          ciphertexts[v].begin());
                cipher(ciphertexts[v].data(), key.data());
            }

            // XOR all 256 ciphertexts byte-by-byte
            for (int bytePos = 0; bytePos < blockSize; ++bytePos) {
                uint8_t xorSum = 0;
                for (int v = 0; v < 256; ++v)
                    xorSum ^= ciphertexts[v][bytePos];

                totalTests++;
                if (xorSum == 0) {
                    balancedCount++;
                }
            }
        }
    }

    double balancedFrac = static_cast<double>(balancedCount) / totalTests;

    details << "Total (activePos × trial × bytePos) tests: " << totalTests << "\n"
            << "Balanced outputs (XOR sum = 0): " << balancedCount
            << " (" << std::fixed << std::setprecision(2)
            << 100.0 * balancedFrac << "%)\n"
            << "Expected by chance: ~0.4% (1/256 per position)\n";

    // If the cipher is ideal random, balance occurs with prob 1/256 ≈ 0.39%
    // Any significant excess above this is suspicious
    const double chanceFrac  = 1.0 / 256.0;
    const double threshold   = chanceFrac * 5.0;   // 5× above chance = bad
    double excessFrac = std::max(0.0, balancedFrac - chanceFrac);
    double score = 100.0 * std::max(0.0, 1.0 - excessFrac / threshold);

    return {
        "Integral / Saturation Attack",
        score,
        VerdictStr(score),
        details.str()
    };
}


}