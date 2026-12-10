cmake_minimum_required(VERSION 3.20)
project(rosmontis_mnemonic C)
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "Only 64-bit builds are supported (4 GiB default working memory).")
endif()
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(ARGON argon2/src)
set(ARGON_SOURCES
  ${ARGON}/argon2.c ${ARGON}/core.c ${ARGON}/encoding.c
  ${ARGON}/ref.c ${ARGON}/thread.c ${ARGON}/blake2/blake2b.c)
set(WALLET_SOURCES wallet.c keccak.c vendor/ripemd160.c
  vendor/utf8proc-2.12.0/utf8proc.c
  vendor/secp256k1-0.8.0/src/secp256k1.c
  vendor/secp256k1-0.8.0/src/precomputed_ecmult.c
  vendor/secp256k1-0.8.0/src/precomputed_ecmult_gen.c)
set(CORE_INCLUDES . argon2/include ${ARGON}
  vendor vendor/secp256k1-0.8.0/include vendor/utf8proc-2.12.0)
if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
  enable_language(OBJC)
  add_executable(RosmontisPad MACOSX_BUNDLE ios/App.m ios/PadDerivation.c
    platform_posix.c sha2.c ${ARGON_SOURCES} ${WALLET_SOURCES})
  target_include_directories(RosmontisPad PRIVATE ${CORE_INCLUDES})
  target_compile_definitions(RosmontisPad PRIVATE ROSMONTIS_PROGRESS SECP256K1_STATIC UTF8PROC_STATIC)
  set_source_files_properties(ios/App.m PROPERTIES COMPILE_OPTIONS -fobjc-arc)
  find_library(UIKIT UIKit REQUIRED)
  find_library(FOUNDATION Foundation REQUIRED)
  target_link_libraries(RosmontisPad PRIVATE "${UIKIT}" "${FOUNDATION}")
  set(ROSMONTIS_BUNDLE_ID "io.github.rosmontis2333.rosmontispad" CACHE STRING "App bundle identifier")
  set(ROSMONTIS_DEVELOPMENT_TEAM "" CACHE STRING "Apple Developer team identifier")
  set_target_properties(RosmontisPad PROPERTIES
    MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/ios/Info.plist"
    XCODE_ATTRIBUTE_TARGETED_DEVICE_FAMILY "2"
    XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "${ROSMONTIS_BUNDLE_ID}"
    XCODE_ATTRIBUTE_CODE_SIGN_STYLE "Automatic"
    XCODE_ATTRIBUTE_DEVELOPMENT_TEAM "${ROSMONTIS_DEVELOPMENT_TEAM}"
    XCODE_GENERATE_SCHEME TRUE)
  return()
endif()

add_executable(rosmontis-mnemonic main.c sha2.c ${ARGON_SOURCES})
target_include_directories(rosmontis-mnemonic PRIVATE . argon2/include ${ARGON})
target_compile_definitions(rosmontis-mnemonic PRIVATE ROSMONTIS_PROGRESS)
if(WIN32)
  target_sources(rosmontis-mnemonic PRIVATE platform_windows.c)
  target_compile_definitions(rosmontis-mnemonic PRIVATE _WIN32_WINNT=0x0A00)
else()
  find_package(Threads REQUIRED)
  target_sources(rosmontis-mnemonic PRIVATE platform_posix.c)
  target_link_libraries(rosmontis-mnemonic PRIVATE Threads::Threads)
endif()
if(MSVC)
  target_compile_options(rosmontis-mnemonic PRIVATE /O2 /utf-8 /W4)
  target_compile_definitions(rosmontis-mnemonic PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(rosmontis-mnemonic PRIVATE -O2 -Wall -Wextra)
endif()
include(CTest)
if(BUILD_TESTING)
  add_executable(rosmontis-selftest tests/selftest.c sha2.c ${ARGON_SOURCES})
  target_include_directories(rosmontis-selftest PRIVATE . tests argon2/include ${ARGON})
  target_compile_definitions(rosmontis-selftest PRIVATE ROSMONTIS_PROGRESS)
  if(WIN32)
    target_sources(rosmontis-selftest PRIVATE platform_windows.c)
    target_compile_definitions(rosmontis-selftest PRIVATE _WIN32_WINNT=0x0A00)
  else()
    target_sources(rosmontis-selftest PRIVATE platform_posix.c)
    target_link_libraries(rosmontis-selftest PRIVATE Threads::Threads)
  endif()
  if(MSVC)
    target_compile_options(rosmontis-selftest PRIVATE /O2 /utf-8)
  endif()
  add_test(NAME crypto_and_secure_memory COMMAND rosmontis-selftest)
endif()

if(APPLE)
  find_program(CODESIGN codesign REQUIRED)
  add_custom_command(TARGET rosmontis-mnemonic POST_BUILD
    COMMAND "${CODESIGN}" --force --sign - "$<TARGET_FILE:rosmontis-mnemonic>")
  if(BUILD_TESTING)
    add_custom_command(TARGET rosmontis-selftest POST_BUILD
      COMMAND "${CODESIGN}" --force --sign - "$<TARGET_FILE:rosmontis-selftest>")
  endif()
endif()

foreach(target rosmontis-mnemonic rosmontis-selftest)
  if(TARGET ${target})
    target_sources(${target} PRIVATE ${WALLET_SOURCES})
    target_compile_definitions(${target} PRIVATE SECP256K1_STATIC UTF8PROC_STATIC)
    target_include_directories(${target} PRIVATE vendor vendor/secp256k1-0.8.0/include vendor/utf8proc-2.12.0)
    if(WIN32)
      target_link_libraries(${target} PRIVATE bcrypt)
    endif()
  endif()
endforeach()

if(NOT MSVC)
  set_source_files_properties(vendor/secp256k1-0.8.0/src/secp256k1.c PROPERTIES COMPILE_OPTIONS "-Wno-unused-function")
endif()
