
#include <cstdint>
#include <cstdio>
#include <vector>
#include <algorithm>
#include <cmath>
#include <numeric>

#include "Utils.h"


// ============================================================================
// P-BOX EVALUATION
// ============================================================================
//
// permutation[i] tells us which *input* bit position feeds *output* bit
// position i:  new_arr[i] = old_arr[permutation[i]]
//
// `size` is the number of output bits. The number of input bits is not
// given explicitly, so we infer it as (max(permutation[i]) + 1). This lets
// the same code analyze:
//   - pure bit permutations (inputSize == size, every input bit used once)
//   - expansion permutations (inputSize < size, e.g. DES E: 32 -> 48)
//   - compression permutations (inputSize > size, e.g. DES PC1: 64 -> 56)

namespace pbox_eval {

inline int InferInputSize(const int permutation[], int size) {
    int maxIdx = -1;
    for (int i = 0; i < size; i++) maxIdx = std::max(maxIdx, permutation[i]);
    return maxIdx + 1;
}

enum class PBoxType { Permutation, Expansion, Compression, Irregular };

inline PBoxType ClassifyAndCheckBijective(const int permutation[], int size, int inputSize,
                                           bool* isBijective) {
    *isBijective = false;
    if (inputSize == size) {
        std::vector<int> seen(size, 0);
        bool ok = true;
        for (int i = 0; i < size; i++) {
            if (permutation[i] < 0 || permutation[i] >= size) { ok = false; break; }
            seen[permutation[i]]++;
        }
        if (ok) {
            bool bij = true;
            for (int c : seen) if (c != 1) { bij = false; break; }
            *isBijective = bij;
            return bij ? PBoxType::Permutation : PBoxType::Irregular;
        }
        return PBoxType::Irregular;
    } else if (inputSize < size) {
        return PBoxType::Expansion;
    } else {
        return PBoxType::Compression;
    }
}

// Histogram of how many times each input bit is referenced by the output.
inline std::vector<int> UsageHistogram(const int permutation[], int size, int inputSize) {
    std::vector<int> hist(inputSize, 0);
    for (int i = 0; i < size; i++) hist[permutation[i]]++;
    return hist;
}

// Fixed points: output position i pulling directly from input position i
// (only meaningful when input and output occupy the same index space).
inline int CountFixedPoints(const int permutation[], int size, int inputSize) {
    if (size != inputSize) return -1; // not applicable
    int count = 0;
    for (int i = 0; i < size; i++) if (permutation[i] == i) count++;
    return count;
}

// Cycle decomposition for true bit permutations. Returns the list of cycle
// lengths. Relevant when the same permutation layer is applied repeatedly
// (e.g. a bit-permutation network or a Feistel P-box reused every round):
// a single long cycle mixes bits across many more rounds than several short
// cycles / fixed points would.
inline std::vector<int> CycleLengths(const int permutation[], int size) {
    std::vector<bool> visited(size, false);
    std::vector<int> lengths;
    for (int start = 0; start < size; start++) {
        if (visited[start]) continue;
        int len = 0;
        int cur = start;
        while (!visited[cur]) {
            visited[cur] = true;
            cur = permutation[cur];
            len++;
        }
        lengths.push_back(len);
    }
    std::sort(lengths.begin(), lengths.end());
    return lengths;
}

// Average / max absolute displacement: how far (in index terms) bits move.
// A P-box where output[i] mostly equals input[i] (or a fixed small shift)
// provides weak diffusion; larger, irregular displacement is desirable.
struct DisplacementStats {
    double avgAbsShift = 0.0;
    int maxAbsShift = 0;
};

inline DisplacementStats DisplacementAnalysis(const int permutation[], int size) {
    DisplacementStats s;
    long long sum = 0;
    for (int i = 0; i < size; i++) {
        int shift = std::abs(permutation[i] - i);
        sum += shift;
        s.maxAbsShift = std::max(s.maxAbsShift, shift);
    }
    s.avgAbsShift = static_cast<double>(sum) / size;
    return s;
}

// Block diffusion: split the output into blocks of `blockSize` and, for
// each output block, count how many *distinct* input blocks its bits are
// drawn from. This mirrors the real design goal of ciphers like DES, where
// the P-box must scatter each S-box's 4 output bits into different S-boxes
// (different blocks) in the next round to achieve full diffusion quickly.
// Returns the average number of distinct source blocks per destination
// block (higher, up to min(blockCount, blockSize), is better).
inline double BlockDiffusion(const int permutation[], int size, int inputSize, int blockSize) {
    if (blockSize <= 0 || size % blockSize != 0 || inputSize % blockSize != 0) return -1.0;
    int outBlocks = size / blockSize;
    double sumDistinct = 0.0;
    for (int ob = 0; ob < outBlocks; ob++) {
        std::vector<bool> srcBlockSeen(inputSize / blockSize, false);
        for (int j = 0; j < blockSize; j++) {
            int outIdx = ob * blockSize + j;
            int srcBlock = permutation[outIdx] / blockSize;
            srcBlockSeen[srcBlock] = true;
        }
        int distinct = 0;
        for (bool b : srcBlockSeen) if (b) distinct++;
        sumDistinct += distinct;
    }
    return sumDistinct / outBlocks;
}

}

// Main entry point requested by the interface.
void EvaluatePBox(int permutation[], int size) {
    using namespace pbox_eval;
    std::printf("================ P-BOX CRYPTANALYTIC EVALUATION ================\n");
    std::printf("Output width (size): %d bits\n", size);

    int inputSize = InferInputSize(permutation, size);
    std::printf("Inferred input width: %d bits (from max index referenced + 1)\n", inputSize);

    bool isBijective = false;
    PBoxType type = ClassifyAndCheckBijective(permutation, size, inputSize, &isBijective);
    const char* typeName =
        type == PBoxType::Permutation ? "PURE BIT PERMUTATION (bijective)" :
        type == PBoxType::Expansion   ? "EXPANSION (input bits reused, e.g. DES E-box style)" :
        type == PBoxType::Compression ? "COMPRESSION (some input bits dropped, e.g. DES PC-box style)" :
                                         "IRREGULAR (square but not bijective - check for bugs!)";
    std::printf("Classification: %s\n\n", typeName);

    // Usage histogram
    std::printf("-- Input Bit Usage --\n");
    std::vector<int> hist = UsageHistogram(permutation, size, inputSize);
    int unused = 0, reused = 0, maxUse = 0;
    for (int c : hist) {
        if (c == 0) unused++;
        if (c > 1) reused++;
        maxUse = std::max(maxUse, c);
    }
    std::printf("Unused input bits: %d / %d\n", unused, inputSize);
    std::printf("Input bits referenced more than once: %d\n", reused);
    std::printf("Maximum reuse count of a single input bit: %d\n", maxUse);
    if (type == PBoxType::Permutation && (unused > 0 || maxUse > 1))
        std::printf("  WARNING: classified as a pure permutation but usage is uneven - check input.\n");
    if (type == PBoxType::Expansion) {
        double idealReuse = static_cast<double>(size) / inputSize;
        std::printf("Ideal average reuse for a %d->%d expansion: %.2f times per bit\n", inputSize, size, idealReuse);
        std::printf("(uneven reuse concentrates statistical weight on a few input bits)\n");
    }

    // Fixed points
    std::printf("\n-- Fixed Points --\n");
    int fp = CountFixedPoints(permutation, size, inputSize);
    if (fp >= 0) {
        std::printf("Positions where output[i] = input[i]: %d / %d\n", fp, size);
        std::printf("(fewer fixed points => more bits actually move position => better diffusion)\n");
    } else {
        std::printf("Not applicable (input width %d != output width %d).\n", inputSize, size);
    }

    // Cycle structure (only for true permutations)
    std::printf("\n-- Cycle Structure --\n");
    if (type == PBoxType::Permutation) {
        std::vector<int> cycles = CycleLengths(permutation, size);
        std::printf("Number of cycles: %zu\n", cycles.size());
        std::printf("Cycle lengths: ");
        for (size_t i = 0; i < cycles.size(); i++) std::printf("%d%s", cycles[i], i + 1 < cycles.size() ? ", " : "\n");
        int longest = cycles.empty() ? 0 : cycles.back();
        std::printf("Longest cycle: %d / %d bits\n", longest, size);
        std::printf("(if this permutation is applied every round, a single cycle of length\n");
        std::printf(" %d gives full positional mixing in %d applications; many short cycles\n", size, size);
        std::printf(" or fixed points mean some bits never reach other positions)\n");
    } else {
        std::printf("Not applicable (cycle structure requires a bijective same-size permutation).\n");
    }

    // Displacement
    std::printf("\n-- Positional Displacement --\n");
    DisplacementStats disp = DisplacementAnalysis(permutation, size);
    std::printf("Average |output_pos - source_pos|: %.2f\n", disp.avgAbsShift);
    std::printf("Maximum |output_pos - source_pos|: %d\n", disp.maxAbsShift);
    std::printf("(low average displacement can indicate the permutation only locally\n");
    std::printf(" shuffles bits rather than spreading them across the whole block)\n");

    // Block diffusion for common block sizes (4-bit nibble, 8-bit byte)
    std::printf("\n-- Block Diffusion (cross-S-box scattering) --\n");
    bool any = false;
    for (int bs : {4, 8}) {
        double d = BlockDiffusion(permutation, size, inputSize, bs);
        if (d >= 0) {
            any = true;
            int maxPossible = std::min(bs, inputSize / bs);
            std::printf("Block size %2d bits: avg distinct source blocks per destination block = %.2f (max possible %d)\n",
                        bs, d, maxPossible);
        }
    }
    if (!any) std::printf("Block size 4/8 do not evenly divide this permutation's dimensions; skipped.\n");
    else std::printf("(higher values mean each output block draws from many different input\n"
                      " blocks, which is exactly the property DES's P-box uses to feed each\n"
                      " S-box's output into several different S-boxes next round)\n");

    std::printf("=================================================================\n");
}