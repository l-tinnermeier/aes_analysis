#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <cstring>
#include <cstdint>

#include "aes.hpp"
#include "aes_modified.hpp"
#include "tests.hpp"

using namespace std;



int main() {
  std::vector<uint8_t> key = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
  };

  std::srand(static_cast<unsigned int>(std::time(nullptr)));
  std::vector<uint8_t> iv = generateIV();

  std::string plaintext;
  std::cout << "Enter some text to encrypt: ";
  std::getline(std::cin, plaintext);

  auto ciphertext_reg = encryptAES256(plaintext, key, iv);
  auto ciphertext_mod = encryptAES256_modified(plaintext, key, iv);

  std::cout << "Original text: " << plaintext << std::endl;
  printHex(ciphertext_reg, "Encrypted Text (Regular AES)");
  printHex(ciphertext_mod, "Encrypted Text (Modified AES)");

  std::string decrypted_reg = decryptAES256(ciphertext_reg, key, iv);
  std::string decrypted_mod = decryptAES256_modified(ciphertext_mod, key, iv);
  std::cout << "Decrypted text via Regular AES: " << decrypted_reg << std::endl;
  std::cout << "Decrypted text via Modified AES: " << decrypted_mod << std::endl;


  cout << "AES & Modified AES Testing program" << endl;

  // === Main testing loop === //

  size_t userChoice = 0;
  bool runningTests = true;
  while (runningTests) {
    cout << "1. Correctness Test" << endl;
    cout << "2. Execution Time Test" << endl;
    cout << "3. Plaintext Sensitivity / Per-Round Avalanche" << endl;
    cout << "4. Key Sensitivity / Per-Round Avalanche" << endl;
    cout << "0. Exit" << endl;

    cout << "Enter a test number to run: ";
    if (!(cin >> userChoice)) break;
    cout << endl << endl;

    switch (userChoice) {
      case 1:
        test1();
        break;
      case 2:
        test2();
        break;
      case 3:
        test3();
        break;
      case 4:
        test4();
        break;
      default:
        runningTests = false;
        break;
    }
  }
  return 0;
}
