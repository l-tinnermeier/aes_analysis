// tests.cpp

#include <iostream>
#include <iomanip>
#include <random>
#include <algorithm>
#include <vector>
#include <string>
#include <cstdint>
#include <chrono>
#include <cmath>
#include <numeric>
#include <stdexcept>
#include <bitset>

#include "tests.hpp"
#include "aes.hpp"
#include "aes_modified.hpp"


using namespace std;

string generateRandomData(size_t length, mt19937_64& gen) {
  uniform_int_distribution<int> dist(0, 255);
  string data(length, '\0');

  for (char& byte : data) { byte = static_cast<char>(dist(gen)); }

  return data;
}

void testCorrectness(const string& plaintext, vector<uint8_t>& key, vector<uint8_t>& iv) {
    auto regular = encryptAES256(plaintext, key, iv);
    auto modified = encryptAES256_modified(plaintext, key, iv);

    auto regular_dec = decryptAES256(regular, key, iv);
    auto modified_dec = decryptAES256_modified(modified, key, iv);

    cout << "Input length: " << plaintext.size() << " bytes" << endl;
    cout << "Regular AES: " << (regular_dec == plaintext ? "PASS" : "FAIL") << endl;
    cout << "Modified AES: " << (modified_dec == plaintext ? "PASS" : "FAIL") << endl;
}

void test1() { 
  cout << "=== TEST 1 ===" << endl;

  // Random number generator for plaintext
  mt19937_64 gen(500);

  // NIST standard key
  vector<uint8_t> key = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
  };

  // NIST standard `iv` value
  vector<uint8_t> iv = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
  };

  // -- Various plaintexts -- //

  // NIST standard
  string baseline_plaintext = {
    '\x6b', '\xc1', '\xbe', '\xe2',
    '\x2e', '\x40', '\x9f', '\x96',
    '\xe9', '\x3d', '\x7e', '\x11',
    '\x73', '\x93', '\x17', '\x2a'
  };

  string empty_plaintext = "";
  string singleblock_plaintext = generateRandomData(16, gen);
  string doubleblock_plaintext = generateRandomData(32, gen);
  string randombinary_plaintext = generateRandomData(1024, gen);

  // -- Various ciphertexts -- //
  auto baseline_ciphertext = encryptAES256(baseline_plaintext, key, iv);

  // -- Expected values -- //
  vector<uint8_t> expected_baseline_ciphertext = {
      0xF5, 0x8C, 0x4C, 0x04, 0xD6, 0xE5, 0xF1, 0xBA,
      0x77, 0x9E, 0xAB, 0xFB, 0x5F, 0x7B, 0xFB, 0xD6
  };

  // -- Passed values -- //
  bool baseline_passed = baseline_ciphertext.size() == 32 && equal(expected_baseline_ciphertext.begin(),
                                                                   expected_baseline_ciphertext.end(), 
                                                                   baseline_ciphertext.begin());

  testCorrectness(baseline_plaintext, key, iv);
  testCorrectness(empty_plaintext, key, iv);
  testCorrectness(singleblock_plaintext, key, iv);
  testCorrectness(doubleblock_plaintext, key, iv);
  testCorrectness(randombinary_plaintext, key, iv);

  // Testing various non-block lengths 
  for (size_t length : {1, 15, 17, 31, 33}) {
      testCorrectness(generateRandomData(length, gen), key, iv);
  }

  // Other tests
  bool regular_sbox = checkSBox(SubBytes, InvSubBytes);
  bool modified_sbox = checkSBox(SubBytesXOR, InvSubBytesXOR);


  cout << "--- Additional Baselines ---" << endl;
  cout << "NIST baseline: " << (baseline_passed ? "PASS" : "FAIL") << endl;
  cout << "Regular S-Box Invertibility: " << (regular_sbox ? "PASS" : "FAIL") << endl;
  cout << "Modified S-Box Invertibility: " << (modified_sbox ? "PASS" : "FAIL") << endl;
}

void test2() {
  cout << "=== TEST 2 ===" << endl;
  using Clock = chrono::steady_clock;
  using Milliseconds = chrono::duration<double, milli>;

  // Matches paper's 59kB test
  constexpr size_t inputBytes = 59000;
  constexpr size_t trials = 20;

  mt19937_64 gen(500);
  string plaintext = generateRandomData(inputBytes, gen);

  vector<uint8_t> key(32);
  vector<uint8_t> iv(16);

  // C++ standard function that fills a buffer with increasing values
  iota(key.begin(), key.end(), 0);
  iota(iv.begin(), iv.end(), 0);

  struct Times {
    double encryptMS;
    double decryptMS;
  };

  auto measure = [&](auto encrypt, auto decrypt) -> Times {
    const auto start = Clock::now();
    auto ciphertext = encrypt(plaintext, key, iv);
    const auto encrypted = Clock::now();
    auto recovered = decrypt(ciphertext, key, iv);
    const auto decrypted = Clock::now();

    if (recovered != plaintext) { throw runtime_error("Test 2 failed to recover the plaintext"); }

    return {
      Milliseconds(encrypted - start).count(),
      Milliseconds(decrypted - encrypted).count()
    };
  };

  vector<Times> regular(trials);
  vector<Times> modified(trials);

  // Warm up both implementations before taking measurements
  measure(encryptAES256, decryptAES256);
  measure(encryptAES256_modified, decryptAES256_modified);

  for (size_t i = 0; i < trials; i++) {
    // Alternate which algorithm runs first
    if (i % 2 == 0) {
      regular[i] = measure(encryptAES256, decryptAES256);
      modified[i] = measure(encryptAES256_modified, decryptAES256_modified);
    } else {
      modified[i] = measure(encryptAES256_modified, decryptAES256_modified);
      regular[i] = measure(encryptAES256, decryptAES256);
    }
  }

  cout << "Trial: Bytes, Regular Encoder MS, Modified Encoder MS, Regular Decoder MS, Modified Decoder MS" << endl;
  for (size_t i = 0; i < trials; i++) {
    cout << i + 1 << ": " 
          << inputBytes << ", " 
          << regular[i].encryptMS << ',' 
          << modified[i].encryptMS << ','
          << regular[i].decryptMS << ',' 
          << modified[i].decryptMS << endl;
  }

  auto summarize = [](const char* label, const vector<Times>& data, auto getTime) {
    double sum = 0;
    for (const auto& trial : data) sum += getTime(trial);
    const double mean = sum / data.size();

    double squaredDiff = 0;
    for (const auto& trial : data) {
      const double diff = getTime(trial) - mean;
      squaredDiff += diff * diff;
    }

    const double sd = sqrt(squaredDiff / (data.size() - 1));
    cout << label << " mean = " << mean << " ms, SD = " << sd << "ms" << endl;
  };

  auto enc = [](const Times& t) { return t.encryptMS; };
  auto dec = [](const Times& t) { return t.decryptMS; };

  summarize("Regular encryption", regular, enc);
  summarize("Modified encryption", modified, enc);
  summarize("Regular decryption", regular, dec);
  summarize("Modified decryption", modified, dec);
}

void test3() {
  cout << "=== TEST 3 ===" << endl;
  constexpr size_t samples = 100;
  constexpr size_t bitsPerBlock = 128;
  constexpr size_t comparisons = samples * bitsPerBlock;

  mt19937_64 gen(500);
  uniform_int_distribution<int> byteDist(0, 255);

  array<uint8_t, 32> key{};
  for (auto& byte : key) { byte = static_cast<uint8_t>(byteDist(gen)); }

  array<uint32_t, Nb * (Nr + 1)> roundKeys{};
  KeyExpansion(key.data(), roundKeys.data());

  struct Totals {
    array<unsigned, Nr + 1> bits{};
    array<unsigned, Nr + 1> bytes{};
  };

  auto compare = [](const RoundTrace& original, const RoundTrace& changed, Totals& totals) {
    for (size_t round = 0; round <= Nr; round++) {
      for (size_t i = 0; i < original[round].size(); i++) { 
        const auto diff = original[round][i] ^ changed[round][i];
        totals.bits[round] += bitset<8>(diff).count();
        totals.bytes[round] += (diff != 0);
      }
    }
  };

  Totals regular, modified;
  Block output{};

  for (size_t sample = 0; sample < samples; sample++) {
    Block plaintext{};
    for (auto& byte : plaintext) { byte = static_cast<uint8_t>(byteDist(gen)); }

    RoundTrace regularBase{}, modifiedBase{};
    AES_encrypt(plaintext.data(), output.data(), roundKeys.data(), &regularBase);
    AES_encrypt_modified(plaintext.data(), output.data(), roundKeys.data(), &modifiedBase);

    for (size_t bit = 0; bit < bitsPerBlock; bit++) {
      Block changed = plaintext;
      changed[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));

      RoundTrace regularChanged{}, modifiedChanged{};
      AES_encrypt(changed.data(), output.data(), roundKeys.data(), &regularChanged);
      AES_encrypt_modified(changed.data(), output.data(), roundKeys.data(), &modifiedChanged);

      compare(regularBase, regularChanged, regular);
      compare(modifiedBase, modifiedChanged, modified);
    }
  }

  cout << "Round: Regular Mean Bits, Modified Mean Bits, Regular Mean Bytes, Modified Mean Bytes" << endl;

  for (size_t round = 0; round <= Nr; round++) {
    const double n = comparisons;
    cout << round << ": "
         << regular.bits[round] / n << ", "
         << modified.bits[round] / n << ", "
         << regular.bytes[round] / n << ", "
         << modified.bytes[round] / n << endl;
  }
}

void test4() {
  cout << "=== TEST 4 ===" << endl;
  constexpr size_t samples = 100;
  constexpr size_t bitsPerKey = 256;
  constexpr size_t comparisons = samples * bitsPerKey;

  mt19937_64 gen(500);
  uniform_int_distribution<int> byteDist(0, 255);

  struct Totals {
    array<unsigned, Nr + 1> bits{};
    array<unsigned, Nr + 1> bytes{};
  };

  auto compare = [](const RoundTrace& original, const RoundTrace& changed, Totals& totals) {
    for (size_t round = 0; round <= Nr; round++) {
      for (size_t i = 0; i < original[round].size(); i++) { 
        const auto diff = original[round][i] ^ changed[round][i];
        totals.bits[round] += bitset<8>(diff).count();
        totals.bytes[round] += (diff != 0);
      }
    }
  };

  Totals regular, modified;
  Block output{};

  for (size_t sample = 0; sample < samples; sample++) {
    Block plaintext{};
    for (auto& byte : plaintext) { byte = static_cast<uint8_t>(byteDist(gen)); }

    array<uint8_t, 32> key{};
    for (auto& byte : key) { byte = static_cast<uint8_t>(byteDist(gen)); }

    array<uint32_t, Nb * (Nr + 1)> roundKeys{};
    KeyExpansion(key.data(), roundKeys.data());

    RoundTrace regularBase{}, modifiedBase{};
    AES_encrypt(plaintext.data(), output.data(), roundKeys.data(), &regularBase);
    AES_encrypt_modified(plaintext.data(), output.data(), roundKeys.data(), &modifiedBase);

    for (size_t bit = 0; bit < bitsPerKey; bit++) {
      // Start from the original key for every flip
      auto changedKey = key;
      changedKey[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));

      array<uint32_t, Nb * (Nr + 1)> changedRoundKeys{};
      KeyExpansion(changedKey.data(), changedRoundKeys.data());

      RoundTrace regularChanged{}, modifiedChanged{};
      AES_encrypt(plaintext.data(), output.data(), changedRoundKeys.data(), &regularChanged);
      AES_encrypt_modified(plaintext.data(), output.data(), changedRoundKeys.data(), &modifiedChanged);

      compare(regularBase, regularChanged, regular);
      compare(modifiedBase, modifiedChanged, modified);

    }
  }

  cout << "Round: Regular Mean Bits, Modified Mean Bits, Regular Mean Bytes, Modified Mean Bytes" << endl;

  for (size_t round = 0; round <= Nr; round++) {
    const double n = comparisons;
    cout << round << ": "
         << regular.bits[round] / n << ", "
         << modified.bits[round] / n << ", "
         << regular.bytes[round] / n << ", "
         << modified.bytes[round] / n << endl;
  }
}
