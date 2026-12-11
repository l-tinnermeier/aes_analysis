// aes_modified.hpp
#pragma once

#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <cstring>
#include <cstdint>
#include <ctime>
#include <cstdlib>

#include "aes.hpp"
// 16 bytes of data form a 4 x 4 array (State)
typedef uint8_t State[4][4];

// === AES Modified Functions === //

// Helpers
void SubBytesXOR(State state);
void InvSubBytesXOR(State state);

// Core functions
void AES_encrypt_modified(const uint8_t* input, uint8_t* output, const uint32_t* roundKeys, RoundTrace* trace = nullptr);
void AES_decrypt_modified(const uint8_t* input, uint8_t* output, const uint32_t* roundKeys);

std::vector<uint8_t> encryptAES256_modified(const std::string& plaintext,
                                   const std::vector<uint8_t>& key, 
                                   const std::vector<uint8_t>& iv);
std::string decryptAES256_modified(const std::vector<uint8_t>& ciphertext,
                                   const std::vector<uint8_t>& key,
                                   const std::vector<uint8_t>& iv);


