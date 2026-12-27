cmake_minimum_required(VERSION 3.20)

project(xxdebug
    VERSION 0.2.0
    DESCRIPTION "C debugger with Windows, Linux, macOS ARM64 and emulator backends"
    LANGUAGES C
)

include(GNUInstallDirs)
include(CTest)

option(XXDEBUG_WITH_EMUL "Build the xxemul emulator backend" ON)
option(XXDEBUG_WITH_NATIVE "Build the host debugger backend (Windows, Linux or macOS ARM64)" ON)
option(XXDEBUG_BUILD_TOOLS "Build the xxdebug command-line debugger" ON)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(_xxdebug_default_tests ON)
else()
    set(_xxdebug_default_tests OFF)
endif()
option(XXDEBUG_BUILD_TESTS "Build xxdebug tests" ${_xxdebug_default_tests})

# Dependencies are sibling checkouts in qt5/_mylibs.
set(XXDEBUG_XXEMUL_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xxemul"
    CACHE PATH "Path to the xxemul source tree")
set(XXDEBUG_CDISASM_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../cdisasm"
    CACHE PATH "Path to the cdisasm source tree")
set(XXDEBUG_XXFCLIB_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xxfclib"
    CACHE PATH "Path to the xxfclib source tree")

function(xxdebug_add_dependencies)
    if(BUILD_SHARED_LIBS)
        set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    endif()
    set(BUILD_SHARED_LIBS OFF)
    set(BUILD_TESTING OFF)
    set(XXEMUL_BUILD_TESTS OFF)
    set(XXEMUL_BUILD_CLI OFF)
    set(XXEMUL_BUILD_VIEWER OFF)
    # The compact native_emul profile otherwise omits process I/O and
    # thread services needed by the hosted debugger.
    if(XXDEBUG_WITH_NATIVE)
        set(XXFC_EMUL_WIDGETS ON)
    endif()
    set(XXFC_BUILD_TESTS OFF)
    set(XXFC_BUILD_SAMPLES OFF)
    set(CDISASM_BUILD_SHARED_LIBS OFF)
    set(CDISASM_BUILD_EXAMPLES OFF)
    set(CDISASM_BUILD_FUZZERS OFF)
    set(CDISASM_BUILD_PACKAGE_TESTS OFF)
    set(CDISASM_VERIFY_GENERATED OFF)
    set(USE_ARCH_X86 ON)
    set(USE_ARCH_ARM ON)
    set(USE_ARCH_MIPS ON)
    set(USE_ARCH_M68K ON)
    set(USE_DISASM_FORMAT ON)
    set(USE_EXTRA_OPCODES ON)
    set(XXEMUL_CDISASM_SOURCE_DIR "${XXDEBUG_CDISASM_SOURCE_DIR}")
    set(XXEMUL_XXFCLIB_SOURCE_DIR "${XXDEBUG_XXFCLIB_SOURCE_DIR}")
    if(XXDEBUG_WITH_EMUL AND NOT TARGET xxemul::xxemul)
        add_subdirectory("${XXDEBUG_XXEMUL_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/_deps/xxemul" EXCLUDE_FROM_ALL)
    endif()
    if(NOT TARGET cdisasm::cdisasm)
        add_subdirectory("${XXDEBUG_CDISASM_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/_deps/cdisasm" EXCLUDE_FROM_ALL)
    endif()
    if(NOT TARGET xxfclib::xxfclib)
        add_subdirectory("${XXDEBUG_XXFCLIB_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}/_deps/xxfclib" EXCLUDE_FROM_ALL)
    endif()
endfunction()
xxdebug_add_dependencies()

set(_xxdebug_sources
    include/xxdebug/xxdebug.h
    src/xxdebug_internal.h
    src/xxdebug.c
    src/xxdebug_host.c
    src/xxdebug_condition.c
    src/backends/xxdebug_backends.c
    src/backends/xxdebug_kvm.c
    src/backends/xxdebug_mem.c
)
if(XXDEBUG_WITH_EMUL)
    list(APPEND _xxdebug_sources src/backends/xxdebug_emul.c)
endif()
if(XXDEBUG_WITH_NATIVE)
    if(WIN32)
        list(APPEND _xxdebug_sources src/backends/xxdebug_windows.c)
        set(_xxdebug_native XXDEBUG_HAVE_WINDOWS=1)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        list(APPEND _xxdebug_sources src/backends/xxdebug_linux.c)
        find_package(Threads REQUIRED)
        add_library(xxdebug_autopages SHARED src/backends/xxdebug_pages_target.c)
        target_compile_definitions(xxdebug_autopages PRIVATE XXDEBUG_AUTO_PAGES)
        target_include_directories(xxdebug_autopages PRIVATE include)
        target_link_libraries(xxdebug_autopages PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
        target_link_options(xxdebug_autopages PRIVATE -Wl,-z,now)
        set_target_properties(xxdebug_autopages PROPERTIES C_VISIBILITY_PRESET hidden)
        # The launcher refuses a group/world-writable runtime.
        add_custom_command(TARGET xxdebug_autopages POST_BUILD
            COMMAND chmod go-w "$<TARGET_FILE:xxdebug_autopages>" VERBATIM)
        install(TARGETS xxdebug_autopages LIBRARY DESTINATION ${CMAKE_INSTALL_BINDIR})
        add_library(xxdebug_pages STATIC src/backends/xxdebug_pages_target.c)
        add_library(xxdebug::pages ALIAS xxdebug_pages)
        target_include_directories(xxdebug_pages PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>")
        target_link_libraries(xxdebug_pages PUBLIC Threads::Threads)
        install(TARGETS xxdebug_pages ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
        set(_xxdebug_native XXDEBUG_HAVE_LINUX=1)
    elseif(APPLE)
        list(APPEND _xxdebug_sources src/backends/xxdebug_macos.c)
        set(_xxdebug_native XXDEBUG_HAVE_MACOS=1)
    endif()
endif()

add_library(xxdebug ${_xxdebug_sources})
if(TARGET xxdebug_pages)
    add_dependencies(xxdebug xxdebug_pages xxdebug_autopages)
endif()
add_library(xxdebug::xxdebug ALIAS xxdebug)
target_compile_features(xxdebug PUBLIC c_std_11)
set_target_properties(xxdebug PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS NO
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})
target_include_directories(xxdebug
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(xxdebug PRIVATE XXDEBUG_BUILDING_LIBRARY
    ${_xxdebug_native})
if(XXDEBUG_WITH_EMUL)
    target_compile_definitions(xxdebug PRIVATE XXDEBUG_HAVE_EMUL=1)
    if(TARGET xxemul::cpm)
        enable_language(CXX)
        target_compile_definitions(xxdebug PRIVATE XXDEBUG_HAVE_CPM=1)
        target_link_libraries(xxdebug PRIVATE xxemul::cpm)
    endif()
    target_link_libraries(xxdebug PRIVATE xxemul::xxemul)
endif()
target_link_libraries(xxdebug PRIVATE cdisasm::cdisasm)
# Windows/Linux process-memory devices use xxfclib. The macOS backend uses
# Mach task-memory operations.
target_link_libraries(xxdebug PRIVATE xxfclib::xxfclib)
if(NOT WIN32)
    target_link_libraries(xxdebug PRIVATE m)   # xxfclib math helpers
endif()
if(NOT BUILD_SHARED_LIBS)
    target_compile_definitions(xxdebug PUBLIC XXDEBUG_STATIC)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # ptrace, /proc and process helpers are POSIX/GNU interfaces.
    set_source_files_properties(src/backends/xxdebug_linux.c PROPERTIES
        COMPILE_DEFINITIONS "_GNU_SOURCE;_FILE_OFFSET_BITS=64")
endif()
if(MSVC)
    target_compile_options(xxdebug PRIVATE /W4)
else()
    target_compile_options(xxdebug PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(XXDEBUG_BUILD_TOOLS)
    add_executable(xxdebug_cli tools/xxdebug.c)
    set_target_properties(xxdebug_cli PROPERTIES OUTPUT_NAME xxdebug)
    target_link_libraries(xxdebug_cli PRIVATE xxdebug::xxdebug)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(xxdebug_cli PRIVATE _POSIX_C_SOURCE=200809L)
    endif()
    install(TARGETS xxdebug_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(XXDEBUG_BUILD_TESTS AND BUILD_TESTING)
    add_subdirectory(tests)
endif()

install(TARGETS xxdebug
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/xxdebug DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
