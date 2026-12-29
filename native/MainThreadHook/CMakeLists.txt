cmake_minimum_required(VERSION 3.16)
project(MainThreadHook LANGUAGES C)

add_library(MainThreadHook SHARED main.c hook.c)
target_include_directories(MainThreadHook PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
if(WIN32)
    target_link_libraries(MainThreadHook PRIVATE user32)
endif()

get_filename_component(WINPROC_BIN_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../build/release" ABSOLUTE)
file(MAKE_DIRECTORY "${WINPROC_BIN_DIR}")

set_target_properties(MainThreadHook PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED YES
    PREFIX ""
    OUTPUT_NAME "MainThreadHook"
    RUNTIME_OUTPUT_DIRECTORY "${WINPROC_BIN_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${WINPROC_BIN_DIR}"
)

# Garante que geradores multi-config, como Visual Studio, também usem build/release.
foreach(CONFIG DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    string(TOUPPER "${CONFIG}" CONFIG_UPPER)
    set_target_properties(MainThreadHook PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY_${CONFIG_UPPER} "${WINPROC_BIN_DIR}"
        LIBRARY_OUTPUT_DIRECTORY_${CONFIG_UPPER} "${WINPROC_BIN_DIR}"
    )
endforeach()

if(MSVC)
    target_compile_options(MainThreadHook PRIVATE /W4)
else()
    target_compile_options(MainThreadHook PRIVATE -Wall -Wextra)
endif()
