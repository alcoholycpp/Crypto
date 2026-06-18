#pragma once

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include <wmmintrin.h>
#include <stdint.h>


inline uint8_t GaloisMultiplyBy2(uint8_t x);
void SubBytes(uint8_t state[16]);
void ShiftRows(uint8_t state[16]);
void MixColumns(uint8_t state[16]);
void AddRoundKey(uint8_t state[16], const uint8_t roundKey[16]);
void SingleRoundAES(uint8_t state[16], const uint8_t roundKey[16]);

void SingleInstructionRoundAES(uint8_t state[16], uint8_t keyRound[16]);