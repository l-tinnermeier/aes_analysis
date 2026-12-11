// tests.hpp
#pragma once

#include <iostream>
#include <random>
#include <algorithm>
#include <vector>
#include <string>
#include <cstdint>
#include <chrono>
#include <cmath>
#include <numeric>
#include <stdexcept>

std::string generateRandomData(std::size_t length, std::mt19937_64& gen);
void testCorrectness(const std::string& plaintext, std::vector<uint8_t>& key, std::vector<uint8_t>& iv);

void test1();
void test2();
void test3();
void test4();
