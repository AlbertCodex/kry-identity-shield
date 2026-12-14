cmake_minimum_required(VERSION 3.20)
project(KRY_Identity_Shield_SDK VERSION 1.0.0 LANGUAGES CXX)

# Prebuilt IMPORTED target for drop-in integration into any Windows x64 C++ game or B2B desktop app:
#   add_subdirectory(path/to/sdk)
#   target_link_libraries(YourApp PRIVATE KRY::IdentityShield)

set(KRY_SHIELD_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
set(KRY_SHIELD_BIN_DIR "${KRY_SHIELD_ROOT}/x64/Release")

add_library(KRY_IdentityShield SHARED IMPORTED GLOBAL)
set_target_properties(KRY_IdentityShield PROPERTIES
    IMPORTED_LOCATION "${KRY_SHIELD_BIN_DIR}/KRY_AntiSpoof.dll"
    IMPORTED_IMPLIB   "${KRY_SHIELD_BIN_DIR}/KRY_AntiSpoof.lib"
    INTERFACE_INCLUDE_DIRECTORIES
        "${KRY_SHIELD_ROOT}/include;${CMAKE_CURRENT_LIST_DIR}/include"
)
add_library(KRY::IdentityShield ALIAS KRY_IdentityShield)

option(KRY_SHIELD_BUILD_EXAMPLES "Build C++20 Anti-Cheat Companion SDK example" ON)
if(KRY_SHIELD_BUILD_EXAMPLES AND EXISTS "${KRY_SHIELD_BIN_DIR}/KRY_AntiSpoof.lib")
    add_executable(KRY_CompanionExample
        "${CMAKE_CURRENT_LIST_DIR}/examples/cpp_anticheat_companion.cpp"
    )
    target_compile_features(KRY_CompanionExample PRIVATE cxx_std_20)
    target_link_libraries(KRY_CompanionExample PRIVATE KRY::IdentityShield)
endif()
