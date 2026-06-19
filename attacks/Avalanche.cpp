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

    

AttackResult AvalancheAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{
    /**
     * AVALANCHE / STRICT AVALANCHE CRITERION
     *
     * Theory:
     *      The Strict Avalanche Criterion (SAC) states that flipping any single
     *      input bit should flip each output bit with probability exactly 0.5.
     *      The "avalanche score" is the mean flip probability across all (input bit,
     *      output bit) pairs; 0.5 is ideal.
     *      Deviation σ from 0.5 measures poor diffusion.
     *
     * Score:
     *      score = 100 × max(0, 1 − deviation / threshold)
     * For each sample:
     *      1. Pick random P and key.
     *      2. Encrypt P → C.
     *      3. For each bit position i in P:
     *      a. Flip bit i: P' = P with bit i toggled.
     *      b. Encrypt P' → C'.
     *      c. Record which output bits flipped: diff = C ⊕ C'.
     * Accumulate flip counts for each (input_bit, output_bit) pair.
     *
     * SAC ideal: each cell = 0.5 (flipped in 50% of cases).
     * Mean absolute deviation from 0.5 is the weakness metric.
     * 
     */


    const int N       = cfg.avalancheSamples;
    const int inBits  = blockSize * 8;
    const int outBits = blockSize * 8;

    // flipMatrix[inBit][outBit] = number of times output bit flipped
    std::vector<std::vector<int>> flipMatrix(inBits, std::vector<int>(outBits, 0));

    std::vector<uint8_t> P(blockSize),  Pp(blockSize);
    std::vector<uint8_t> C(blockSize),  Cp(blockSize);
    std::vector<uint8_t> key(keySize),  diff(blockSize);

    for (int t = 0; t < N; ++t) {
        RandBytes(P.data(),   blockSize);
        RandBytes(key.data(), keySize);

        std::copy(P.begin(), P.end(), C.begin());
        cipher(C.data(), key.data());

        for (int ib = 0; ib < inBits; ++ib) {
            std::copy(P.begin(), P.end(), Pp.begin());
            // Flip bit ib
            Pp[ib / 8] ^= (1u << (ib % 8));

            std::copy(Pp.begin(), Pp.end(), Cp.begin());
            cipher(Cp.data(), key.data());

            XorBufs(diff.data(), C.data(), Cp.data(), blockSize);

            for (int ob = 0; ob < outBits; ++ob) {
                if (diff[ob / 8] & (1u << (ob % 8)))
                    flipMatrix[ib][ob]++;
            }
        }
    }

    // Compute mean flip probability and deviation from 0.5
    double sumProb      = 0.0;
    double sumDevSq     = 0.0;
    double maxDev       = 0.0;

    for (int ib = 0; ib < inBits; ++ib) {
        for (int ob = 0; ob < outBits; ++ob) {
            double p   = static_cast<double>(flipMatrix[ib][ob]) / N;
            double dev = std::abs(p - 0.5);
            sumProb   += p;
            sumDevSq  += dev * dev;
            maxDev     = std::max(maxDev, dev);
        }
    }

    double numCells  = static_cast<double>(inBits) * outBits;
    double meanProb  = sumProb  / numCells;
    double rmsdev    = std::sqrt(sumDevSq / numCells);
    double avalancheWeight = meanProb * outBits; // avg bits flipped per input flip

    std::ostringstream details;
    details << std::fixed << std::setprecision(4)
            << "Samples per input bit: " << N << "\n"
            << "Mean flip probability (ideal=0.5): " << meanProb << "\n"
            << "RMS deviation from 0.5: " << rmsdev << "\n"
            << "Max deviation from 0.5: " << maxDev << "\n"
            << "Mean avalanche weight (bits flipped): "
            << avalancheWeight << " / " << outBits << "\n";

    // Score: rmsdev = 0 → 100; rmsdev ≥ 0.1 → 0
    const double threshold = 0.10;
    double score = 100.0 * std::max(0.0, 1.0 - rmsdev / threshold);

    return {
        "Avalanche / SAC",
        score,
        VerdictStr(score),
        details.str()
    };
}


}