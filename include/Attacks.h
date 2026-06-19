#pragma once


#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace CipherAttacks {


using CipherFn = std::function<void(uint8_t* state, uint8_t* key)>;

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






AttackResult DifferentialAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});


AttackResult LinearAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});


AttackResult IntegralAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});


AttackResult AvalancheAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});
 
AttackResult BicAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});


AttackResult StatisticalAttack(
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});
 
// ─── Full analysis runner ─────────────────────────────────────────────────────
 
/**
 * Run all attacks and return a complete SecurityReport.
 * @param cipherName  Display name (e.g., "AES-1round")
 */
SecurityReport Analyzecipher(
    const std::string& cipherName,
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg = {});



}