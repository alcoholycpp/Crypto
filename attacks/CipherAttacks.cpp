#pragma once
/**
 * =============================================================================
 *  CIPHER ATTACK FRAMEWORK — cipher_attacks.h
 * =============================================================================
 *
 *  A generic cryptanalysis toolkit for block ciphers conforming to:
 *
 *      void Cipher(uint8_t state[], int size, uint8_t key[], int keysize);
 *
 *  The Cipher function modifies `state` in-place.
 *
 *  ATTACKS IMPLEMENTED
 *  -------------------
 *  1. Differential Cryptanalysis
 *     Exploits non-uniform propagation of XOR differences through the cipher.
 *     A secure cipher should yield difference pairs with uniform probability
 *     ~1/256 per output byte.  Bias above this threshold indicates weakness.
 *
 *  2. Linear Cryptanalysis
 *     Exploits linear approximations between plaintext, ciphertext, and key bits.
 *     Measures the maximum bias of Boolean linear relations over many samples.
 *     An ideal cipher shows |bias| ≈ 0 for all non-trivial masks.
 *
 *  3. Integral / Saturation Attack
 *     Sends a complete set of inputs that are "balanced" in one byte (all 256
 *     values) while holding others constant.  After encryption, XOR of all
 *     outputs should be 0 for each byte position if the cipher is weak.
 *     Strong ciphers destroy the balance property quickly.
 *
 *  4. Avalanche / Strict Avalanche Criterion (SAC)
 *     Flipping one input bit should flip each output bit with probability ≈ 0.5.
 *     Measures how fast differences spread — captures diffusion quality.
 *
 *  5. Bit Independence Criterion (BIC)
 *     For any fixed input bit flip, each pair of output bits should change
 *     independently.  Captures inter-bit correlation.
 *
 *  6. Statistical Randomness (Chi-Squared)
 *     Tests whether the output byte distribution deviates from uniform.
 *     A p-value < 0.05 suggests non-random behaviour.
 *
 *  SCORING
 *  -------
 *  Each attack produces a score in [0, 100] (higher = more secure).
 *  A composite "Cryptographic Security Score" is computed as a weighted mean.
 *
 * =============================================================================
 */

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace CipherAttacks {

/** Function type matching the required cipher interface. */
using CipherFn = std::function<void(uint8_t* state, int size,
                                    uint8_t* key,   int keysize)>;

// ─── Per-attack result ────────────────────────────────────────────────────────

struct AttackResult {
    std::string name;           ///< Human-readable attack name
    double      score;          ///< Security score 0–100 (higher = more secure)
    std::string verdict;        ///< Brief verdict string
    std::string details;        ///< Extended diagnostic information
};

// ─── Top-level report ─────────────────────────────────────────────────────────

struct SecurityReport {
    std::string              cipherName;
    int                      blockSize;   ///< bytes
    int                      keySize;     ///< bytes
    std::vector<AttackResult> attacks;
    double                   compositeScore; ///< Weighted average 0–100
    std::string              overallVerdict;

    void print() const;   ///< Pretty-prints the full report
};

// ─── Attack configuration ─────────────────────────────────────────────────────

struct AttackConfig {
    // Differential
    int    diffSamples       = 50'000;   ///< Plaintext pairs per run

    // Linear
    int    linearSamples     = 100'000;  ///< Plaintexts for linear approximation

    // Integral
    int    integralRounds    = 8;        ///< Number of fixed-byte positions probed

    // Avalanche
    int    avalancheSamples  = 10'000;   ///< Random inputs tested

    // BIC
    int    bicSamples        = 5'000;    ///< Samples per bit-pair

    // Statistical
    int    statSamples       = 100'000;  ///< Plaintexts for chi-squared test

    // Weights for composite score (must sum to 1.0)
    double wDiff       = 0.25;
    double wLinear     = 0.20;
    double wIntegral   = 0.15;
    double wAvalanche  = 0.20;
    double wBIC        = 0.10;
    double wStat       = 0.10;
};

// ─── Individual attacks ───────────────────────────────────────────────────────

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
 */
AttackResult differentialAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

/**
 * LINEAR CRYPTANALYSIS
 *
 * Theory:
 *   Find masks (α, β) such that  parity(α·P ⊕ β·C)  has a non-zero bias ε
 *   over random P, fixed key.  The bias is:
 *       ε = |Pr[parity(α·P ⊕ β·C) = 0] − 1/2|
 *   A large |ε| lets the attacker deduce key bits with O(ε^{-2}) data.
 *   A secure cipher keeps |ε| ≤ 2^{−n/2} (the birthday bound).
 *
 * Score:
 *   score = 100 × max(0, 1 − max_bias / threshold)
 */
AttackResult linearAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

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
AttackResult integralAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

/**
 * AVALANCHE / STRICT AVALANCHE CRITERION
 *
 * Theory:
 *   The Strict Avalanche Criterion (SAC) states that flipping any single
 *   input bit should flip each output bit with probability exactly 0.5.
 *   The "avalanche score" is the mean flip probability across all (input bit,
 *   output bit) pairs; 0.5 is ideal.
 *   Deviation σ from 0.5 measures poor diffusion.
 *
 * Score:
 *   score = 100 × max(0, 1 − deviation / threshold)
 */
AttackResult avalancheAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

/**
 * BIT INDEPENDENCE CRITERION
 *
 * Theory:
 *   For a fixed input bit flip i, output bits j and k should change
 *   independently.  The BIC measures the correlation coefficient between
 *   Δout[j] and Δout[k] across all (j,k) pairs and all input bits.
 *   Ideal correlation is 0.
 *
 * Score:
 *   max_corr = max over all pairs and flips
 *   score    = 100 × max(0, 1 − max_corr / threshold)
 */
AttackResult bicAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

/**
 * STATISTICAL RANDOMNESS (Chi-Squared)
 *
 * Theory:
 *   Encrypt many random plaintexts under a fixed key.
 *   Compute χ² over the 256-bucket histogram of each output byte.
 *   Under a uniform distribution, χ² ≈ 255 (degrees of freedom = 255).
 *   A p-value < 0.05 indicates statistically significant non-uniformity.
 *
 * Score:
 *   Worst p-value across all output bytes, mapped to [0,100].
 */
AttackResult statisticalAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

// ─── Full analysis runner ─────────────────────────────────────────────────────

/**
 * Run all attacks and return a complete SecurityReport.
 * @param cipherName  Display name (e.g., "AES-1round")
 */
SecurityReport analyzecipher(
    const std::string& cipherName,
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});

} // namespace CipherAttacks