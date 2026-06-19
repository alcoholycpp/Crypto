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

AttackResult LinearAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{
    /**
     * LINEAR CRYPTANALYSIS
     *
     * Theory:
     *      Find masks (α, β) such that  parity(α·P ⊕ β·C)  has a non-zero bias ε
     *      over random P, fixed key.  The bias is:
     *          ε = |Pr[parity(α·P ⊕ β·C) = 0] − 1/2|
     *      A large |ε| lets the attacker deduce key bits with O(ε^{-2}) data.
     *      A secure cipher keeps |ε| ≤ 2^{−n/2} (the birthday bound).
     *
     * Score:
     *      score = 100 × max(0, 1 − max_bias / threshold)
     * For each mask pair (α, β) chosen from a random set:
     *      count the fraction of plaintexts where parity(α·P ⊕ β·C) = 0.
     *      bias = |fraction − 0.5|
     *
     * We search over:
     *      - Single-byte masks:  α has one non-zero byte, β has one non-zero byte
     *      - Combined masks: α = β = same non-zero byte
     *      The worst-case bias over all tested masks is the vulnerability metric.
     */

    const int N = cfg.linearSamples;

    // Build a list of (α, β) mask pairs to test
    // α is applied to plaintext, β to ciphertext
    std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> masks;

    auto makeMask = [&](int byteIdx, uint8_t val) {
        std::vector<uint8_t> m(blockSize, 0);
        if (byteIdx < blockSize) m[byteIdx] = val;
        return m;
    };

    for (int b = 0; b < std::min(blockSize, 4); ++b) {
        for (uint8_t v : {uint8_t(0x01), uint8_t(0x80), uint8_t(0x0F), uint8_t(0xFF)}) {
            auto ma = makeMask(b, v);
            auto mb = makeMask((b + 1) % blockSize, v);
            masks.push_back({ma, mb});
            masks.push_back({ma, ma});
        }
    }
    // All-ones mask
    {
        std::vector<uint8_t> allones(blockSize, 0xFF);
        masks.push_back({allones, allones});
    }

    double worstBias = 0.0;
    std::ostringstream details;
    details << std::fixed << std::setprecision(6);

    std::vector<uint8_t> P(blockSize), C(blockSize), key(keySize);

    for (const auto& [alpha, beta] : masks) {
        int agree = 0;
        RandBytes(key.data(), keySize);   // Fix key per mask test

        for (int t = 0; t < N; ++t) {
            RandBytes(P.data(), blockSize);
            std::copy(P.begin(), P.end(), C.begin());
            cipher(C.data(), key.data());

            int bit = DotProduct(alpha.data(), P.data(), blockSize)
                    ^ DotProduct(beta.data(),  C.data(), blockSize);
            if (bit == 0) agree++;
        }

        double bias = std::abs(static_cast<double>(agree) / N - 0.5);
        worstBias   = std::max(worstBias, bias);

        details << "  α[0]=" << std::hex << (int)alpha[0]
                << " β[0]=" << (int)beta[0]
                << " → bias=" << std::dec << std::fixed << bias << "\n";
    }

    // Expected: |bias| ≤ 2^{-(n/2)} ≈ 2^{-4} = 0.0625 for an 8-byte block
    // We use a practical threshold of 0.02 (2%)
    const double threshold = 0.02;
    double score = 100.0 * std::max(0.0, 1.0 - worstBias / threshold);

    std::ostringstream fullDetails;
    fullDetails << "Samples: " << N << "  |  Worst |bias|: "
                << std::fixed << std::setprecision(6) << worstBias << "\n"
                << details.str();

    return {
        "Linear Cryptanalysis",
        score,
        VerdictStr(score),
        fullDetails.str()
    };
}


}