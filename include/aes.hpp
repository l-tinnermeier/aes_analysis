// aes.hpp
#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <cstring>
#include <cstdint>
#include <ctime>
#include <cstdlib>
#include <array>

// 16 bytes of data form a 4 x 4 array (State)
typedef uint8_t State[4][4];

// Matrix variables
inline constexpr int Nb = 4;
inline constexpr int Nk = 8;
inline constexpr int Nr = 14;

using Block = std::array<uint8_t, 16>;
using RoundTrace = std::array<Block, Nr + 1>;

inline void recordRound(RoundTrace* trace, int round, const State& state) {
  if (!trace) return;
  for (size_t col = 0; col < 4; col++) {
    for (size_t row = 0; row < 4; row++) { (*trace)[round][4 * col + row] = state[row][col]; }
  }
}

// Helper functions
uint8_t gmul(uint8_t a, uint8_t b);
void printHex(const std::vector<uint8_t>& data, const std::string& label);

std::vector<uint8_t> padInput(const std::string& input);
std::string removePadding(const std::vector<uint8_t>& paddedData);
bool checkSBox(void (*forward)(State), void(*inverse)(State));

// AES helper functions
void SubBytes(State state);
void InvSubBytes(State state);

void ShiftRows(State state);
void InvShiftRows(State state);

void MixColumns(State state);
void InvMixColumns(State state);

void AddRoundKey(State state, const uint32_t* roundKey);
void KeyExpansion(const uint8_t* key, uint32_t* expandedKey);

std::vector<uint8_t> generateIV();


// AES functions
void AES_encrypt(const uint8_t* input, uint8_t* output, const uint32_t* roundKeys, RoundTrace* trace = nullptr);
void AES_decrypt(const uint8_t* input, uint8_t* output, const uint32_t* roundKeys);

std::vector<uint8_t> encryptAES256(const std::string& plaintext,
                                   const std::vector<uint8_t>& key, 
                                   const std::vector<uint8_t>& iv);
std::string decryptAES256(const std::vector<uint8_t>& ciphertext,
                          const std::vector<uint8_t>& key,
                          const std::vector<uint8_t>& iv);




