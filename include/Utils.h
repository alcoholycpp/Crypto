#pragma once

namespace bitutils{

    inline int PopCount(unsigned long long x) {
        int c = 0;
        while (x) { c += (x & 1ULL); x >>= 1; }
        return c;
    }

    inline int Parity(unsigned long long x) {
        return PopCount(x) & 1;
    }

    inline bool IsPowerOfTwo(int x) {
        return x > 0 && (x & (x - 1)) == 0;
    }

    // log2 for an exact power of two, else -1
    inline int ExactLog2(int x) {
        if (!IsPowerOfTwo(x)) return -1;
        int n = 0;
        while ((1 << n) < x) n++;
        return n;
}

    // Smallest number of bits needed to represent value v (v=0 -> 1 bit)
    inline int BitsNeeded(unsigned long long v) {
        int n = 1;
        while ((1ULL << n) <= v) n++;
        return n;
    }

    
}



std::mt19937& Rng();
void RandBytes(uint8_t* buf, int n);
void XorBufs(uint8_t* dst, const uint8_t* a, const uint8_t* b, int n);
int DotProduct(const uint8_t* a, const uint8_t* b, int n);
double ChiSquared(const int* hist, int n);
double Chi2pvalue(double chi2, int df = 255);
std::string ScoreBar(double score, int width = 30);
std::string VerdictStr(double score);


