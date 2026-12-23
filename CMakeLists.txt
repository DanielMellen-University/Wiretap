cmake_minimum_required(VERSION 3.20)
project(Wiretap VERSION 0.1.0 LANGUAGES C)

add_executable(wiretap src/main.c src/capture.c src/packet.c src/summary.c)
set_target_properties(wiretap PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
if(MSVC)
    target_compile_options(wiretap PRIVATE /W4 /WX)
    target_compile_definitions(wiretap PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(wiretap PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME wiretap-cli COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/check.py" "$<TARGET_FILE:wiretap>")
endif()
