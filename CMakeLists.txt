cmake_minimum_required(VERSION 3.16)
project(AESAnalysis LANGUAGES CXX)
add_executable(
  aes_analysis
  src/main.cpp
  src/aes.cpp
  src/aes_modified.cpp
  src/tests.cpp
)

target_include_directories(aes_analysis PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(aes_analysis PRIVATE cxx_std_17)

set_target_properties(aes_analysis PROPERTIES CXX_EXTENSIONS OFF)
