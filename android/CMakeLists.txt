# Build libsignvm.so for Android via the NDK.
#
# Standalone:
#   cmake -S android -B build-android \
#     -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
#     -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24
#   cmake --build build-android
#
# Or from app/build.gradle:  externalNativeBuild { cmake { path "../signvm/android/CMakeLists.txt" } }
cmake_minimum_required(VERSION 3.18)
project(signvm C)

set(CMAKE_C_STANDARD 11)
set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)

file(GLOB CRYPTO_SOURCES ${ROOT}/src/crypto/*.c)

# asm.c (the text assembler) is a build-time/dev tool; ship pre-compiled .svmb
# and leave it out of the app to keep the library small.
add_library(signvm SHARED
    ${CRYPTO_SOURCES}
    ${ROOT}/src/vm.c
    ${ROOT}/src/protect.c
    ${CMAKE_CURRENT_SOURCE_DIR}/signvm_jni.c)

target_include_directories(signvm PRIVATE ${ROOT}/include ${ROOT}/src)
target_compile_options(signvm PRIVATE -Wall -Wextra -O2 -fvisibility=hidden)
