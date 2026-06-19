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




void SecurityReport::print() const {
    const int W = 72;
    std::string sep(W, '=');
    std::string sep2(W, '-');

    std::cout << "\n" << sep << "\n";
    std::cout << "  CRYPTOGRAPHIC SECURITY ANALYSIS\n";
    std::cout << "  Cipher: " << cipherName
              << "  |  Block: " << blockSize << "B"
              << "  |  Key: "   << keySize   << "B (" << keySize*8 << " bits)\n";
    std::cout << sep << "\n\n";

    for (const auto& a : attacks) {
        std::cout << "  ┌─ " << a.name << "\n";
        std::cout << "  │  Score:   "
                  << std::fixed << std::setprecision(1)
                  << a.score << " / 100  "
                  << ScoreBar(a.score)
                  << "  " << a.verdict << "\n";

        // Indent details
        std::istringstream ss(a.details);
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty())
                std::cout << "  │  " << line << "\n";
        }
        std::cout << "  +" << std::string(W-3, '-') << "\n\n";
    }

    std::cout << sep << "\n";
    std::cout << "  COMPOSITE SECURITY SCORE: "
              << std::fixed << std::setprecision(1)
              << compositeScore << " / 100  "
              << ScoreBar(compositeScore, 40) << "\n";
    std::cout << "  OVERALL VERDICT:  " << overallVerdict << "\n";

    if (compositeScore >= 90)
        std::cout << "  → Cipher shows strong resistance to all tested attacks.\n";
    else if (compositeScore >= 70)
        std::cout << "  → Cipher shows adequate security; some weaknesses present.\n";
    else if (compositeScore >= 50)
        std::cout << "  → Cipher is WEAK; significant structure leaks detected.\n";
    else
        std::cout << "  → Cipher is CRITICALLY WEAK or BROKEN under these attacks.\n";

    std::cout << sep << "\n\n";
}



SecurityReport Analyzecipher(
    const std::string& cipherName,
    const CipherFn& cipher,
    int blockSize, int keySize,
    const AttackConfig& cfg)
{
    SecurityReport report;
    report.cipherName = cipherName;
    report.blockSize  = blockSize;
    report.keySize    = keySize;

    std::cout << "Running differential attack...  " << std::flush;
    auto r1 = DifferentialAttack(cipher, blockSize, keySize, cfg);
    std::cout << "done (" << std::fixed << std::setprecision(1) << r1.score << ")\n";

    std::cout << "Running linear attack...        " << std::flush;
    auto r2 = LinearAttack(cipher, blockSize, keySize, cfg);
    std::cout << "done (" << r2.score << ")\n";

    std::cout << "Running integral attack...      " << std::flush;
    auto r3 = IntegralAttack(cipher, blockSize, keySize, cfg);
    std::cout << "done (" << r3.score << ")\n";

    std::cout << "Running avalanche/SAC test...   " << std::flush;
    auto r4 = AvalancheAttack(cipher, blockSize, keySize, cfg);
    std::cout << "done (" << r4.score << ")\n";

    std::cout << "Running BIC test...             " << std::flush;
    auto r5 = BicAttack(cipher, blockSize, keySize, cfg);
    std::cout << "done (" << r5.score << ")\n";

    std::cout << "Running statistical test...     " << std::flush;
    auto r6 = StatisticalAttack(cipher, blockSize, keySize, cfg);
    std::cout << "done (" << r6.score << ")\n\n";

    report.attacks = {r1, r2, r3, r4, r5, r6};

    report.compositeScore =
        cfg.wDiff      * r1.score +
        cfg.wLinear    * r2.score +
        cfg.wIntegral  * r3.score +
        cfg.wAvalanche * r4.score +
        cfg.wBIC       * r5.score +
        cfg.wStat      * r6.score;

    report.overallVerdict = VerdictStr(report.compositeScore);
    return report;
}





}